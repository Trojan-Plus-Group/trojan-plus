/*
 * This file is part of the Trojan Plus project.
 * Trojan is an unidentifiable mechanism that helps you bypass GFW.
 * Trojan Plus is derived from original trojan project and writing
 * for more experimental features.
 * Copyright (C) 2017-2020  The Trojan Authors.
 * Copyright (C) 2020 The Trojan Plus Group Authors.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "clientsession.h"

#include "core/service.h"
#include "core/utils.h"
#include "proto/trojanrequest.h"
#include "proto/udppacket.h"
#include "mem/memallocator.h"
#include <memory>

using namespace boost::asio::ip;
using namespace boost::asio::ssl;

ClientSession::ClientSession(Service* _service, const Config& config, context& ssl_context)
    : SocketSession(_service, config),
      status(HANDSHAKE),
      first_packet_recv(false),
      in_socket(_service->get_io_context()),
      m_ssl_ctx(ssl_context),
      udp_socket(_service->get_io_context()) {
    set_session_name("ClientSession");
    get_pipeline_component().allocate_session_id();
}

ClientSession::~ClientSession() { get_pipeline_component().free_session_id(); }

tcp::socket& ClientSession::accept_socket() { return in_socket; }

bool ClientSession::prepare_session() {
    boost::system::error_code ec;

    set_in_endpoint(in_socket.remote_endpoint(ec));
    if (ec) {
        _log_with_date_time("cannot get get_in_endpoint() in prepare_session", Log::FATAL);
        destroy();
        return false;
    }
    // prepare_ssl_reuse is now called inside TlsOutboundTransport::async_connect.
    return true;
}

void ClientSession::start() {
    if (prepare_session()) {
        in_async_read();
    }
}
void ClientSession::recv_ack_cmd(size_t ack_count) {
    SocketSession::recv_ack_cmd(ack_count);
    if (pipeline_session && get_pipeline_component().is_wait_for_pipeline_ack()) {
        in_async_read();
    }
}
std::shared_ptr<ReadBufWithGuard> ClientSession::get_in_read_buf(tp::streambuf* copy_src /*= nullptr*/){
    std::shared_ptr<ReadBufWithGuard> ret;

    if((m_out && m_out->is_via_quic())){
        // should be quic, return a new buff for ack
        ret = TP_MAKE_SHARED(ReadBufWithGuard);
    }else{
        if(!in_read_buf){
            in_read_buf = TP_MAKE_SHARED(ReadBufWithGuard);
        }
        ret = in_read_buf;
        ret->consume_all();
    }

    if(copy_src){
        streambuf_append(*ret, *copy_src);
    }

    return ret;
}
void ClientSession::in_async_read() {
    if (pipeline_session && get_pipeline_component().is_using_pipeline() && status == FORWARD) {
        if (!get_pipeline_component().pre_call_ack_func()) {
            _log_with_endpoint_DEBUG(get_in_endpoint(), "session_id: " + tp::to_string(get_session_id()) +
                                                          " Cannot ClientSession::in_async_read ! Is waiting for ack");
            return;
        }
        _log_with_endpoint_DEBUG(get_in_endpoint(),
          "session_id: " + tp::to_string(get_session_id()) +
            " Permit to ClientSession::in_async_read! ack:" + tp::to_string(get_pipeline_component().pipeline_ack_counter));
    }
    
    if (local_read_pending || padding_retry_pending) return;
    local_read_pending = true;
    auto read_buf = get_in_read_buf();
    read_buf->begin_read(__FILE__, __LINE__);
    auto self = shared_from_this();
    in_socket.async_read_some(
      read_buf->prepare(MAX_BUF_LENGTH), tp::bind_mem_alloc([this, self, read_buf](const boost::system::error_code error, size_t length) {
          read_buf->end_read();
          local_read_pending = false;
          if (padding_retry_pending) {
              if (!error && length) {
                  read_buf->commit(length);
                  streambuf_append(out_write_buf, read_buf->to_string_view());
              }
              reconnect_legacy();
              return;
          }
          if (error == boost::asio::error::operation_aborted) {
              return;
          }
          if (error) {
              output_debug_info_ec(error);
              destroy();
              return;
          }
          read_buf->commit(length);
          in_recv(read_buf);
      }));
}

void ClientSession::in_async_write(const std::string_view& data, size_t ack_count) {

    _log_with_date_time_DEBUG("ClientSession::in_async_write status: " + tp::to_string((int)status) +
                              " session_id: " + tp::to_string(get_session_id()) + " length: " + tp::to_string(data.length()) +
                              " checksum: " + tp::to_string(get_checksum(data)));

    _write_data_to_file_DEBUG(get_session_id(), "ClientSession_in_async_write", data);

    if (pipeline_session && get_pipeline_component().is_using_pipeline() && status == FORWARD) {
        get_pipeline_component().set_async_writing_data(true);
    }

    auto self      = shared_from_this();
    auto data_copy = get_service()->get_sending_data_allocator().allocate(data);
    boost::asio::async_write(
      in_socket, data_copy->data(), tp::bind_mem_alloc([this, self, data_copy, ack_count](const boost::system::error_code error, size_t) {
          get_service()->get_sending_data_allocator().free(data_copy);
          if (error) {
              output_debug_info_ec(error);
              destroy();
              return;
          }

          if (pipeline_session && get_pipeline_component().is_using_pipeline() && status == FORWARD) {

              if (get_pipeline_component().is_write_close_future() &&
                  !get_pipeline_component().get_pipeline_data_cache().has_queued_data()) {
                  output_debug_info_ec(error);
                  destroy();
                  return;
              }

              get_pipeline_component().set_async_writing_data(false);

              get_service()->session_async_send_to_pipeline(
                *this, PipelineRequest::ACK, "",
                tp::bind_mem_alloc([this, self](const boost::system::error_code error) {
                    if (error) {
                        output_debug_info_ec(error);
                        destroy();
                        return;
                    }

                    in_sent();
                }),
                ack_count);
          } else {
              in_sent();
          }
      }));
}

void ClientSession::out_async_read() {
    if (pipeline_session && get_pipeline_component().is_using_pipeline()) {
        get_pipeline_component().get_pipeline_data_cache().async_read(
          [this](const std::string_view& data, size_t ack_count) { out_recv(data, ack_count); });
    } else if (use_download_slots()) {
        download_read();
    } else {
        out_read_buf.begin_read(__FILE__, __LINE__);
        out_read_buf.consume_all();
        auto self = shared_from_this();
        m_out->async_read_some(
          out_read_buf.prepare(MAX_BUF_LENGTH), tp::bind_mem_alloc([this, self](const boost::system::error_code error, size_t length) {
              out_read_buf.end_read();
              if (error) {
                  output_debug_info_ec(error);
                  destroy();
                  return;
              }
              out_read_buf.commit(length);
              out_recv(out_read_buf);
          }));
    }
}

bool ClientSession::use_download_slots() {
    return status == FORWARD && !pipeline_session && m_out;
}

void ClientSession::download_read() {
    if (!use_download_slots() || download_terminal_pending || download_read_slot != -1 ||
        download_ready_slot != -1) {
        return;
    }

    int slot = -1;
    for (int i = 0; i < 2; ++i) {
        if (download_slots[i].state == DownloadSlotState::EMPTY) {
            slot = i;
            break;
        }
    }
    if (slot == -1) {
        return;
    }

    auto& download_slot = download_slots[slot];
    if (!download_slot.buf) {
        download_slot.buf = TP_MAKE_SHARED(ReadBufWithGuard);
    }
    download_slot.buf->consume_all();
    download_slot.buf->begin_read(__FILE__, __LINE__);
    download_slot.state = DownloadSlotState::READING;
    download_read_slot = slot;

    auto self = shared_from_this();
    auto buf  = download_slot.buf;
    m_out->async_read_some(buf->prepare(MAX_BUF_LENGTH),
      tp::bind_mem_alloc([this, self, buf, slot](const boost::system::error_code error, size_t length) {
          download_read_done(slot, error, length);
      }));
}

void ClientSession::download_read_done(int slot, const boost::system::error_code& error, size_t length) {
    auto& download_slot = download_slots[slot];
    download_slot.buf->end_read();
    if (download_slot.state != DownloadSlotState::READING || download_read_slot != slot) {
        return;
    }
    download_read_slot = -1;
    if (padding_retry_pending) {
        download_slot.state = DownloadSlotState::EMPTY;
        download_slot.buf->consume_all();
        reconnect_legacy();
        return;
    }

    if (status == DESTROY) {
        download_slot.state = DownloadSlotState::EMPTY;
        download_slot.buf->consume_all();
        return;
    }
    // Drain already-read data before propagating outbound EOF or failure.
    if (error || length == 0) {
        download_slot.state = DownloadSlotState::EMPTY;
        download_slot.buf->consume_all();
        if (retry_legacy()) return;
        download_terminal_error   = error ? error : boost::asio::error::eof;
        download_terminal_pending = true;
        download_finish();
        return;
    }

    download_slot.buf->commit(length);
    if (padding.enabled()) {
        tp::string plain;
        const bool valid = padding.decode(download_slot.buf->to_string_view(), plain);
        download_slot.buf->consume_all();
        if (!valid) {
            download_slot.state = DownloadSlotState::EMPTY;
            if (!retry_legacy()) destroy();
            return;
        }
        streambuf_append(*download_slot.buf, plain);
        length = plain.size();
        if (!upload_pending) in_async_read();
        if (plain.empty()) {
            download_slot.state = DownloadSlotState::EMPTY;
            download_read();
            return;
        }
    }
    download_slot.state = DownloadSlotState::READY;
    get_stat().inc_recv_len(length);
    if (download_write_slot == -1) {
        download_write(slot);
    } else {
        download_ready_slot = slot;
    }
    download_read();
}

void ClientSession::download_write(int slot) {
    auto& download_slot = download_slots[slot];
    if (status == DESTROY || download_write_slot != -1 || download_slot.state != DownloadSlotState::READY) {
        return;
    }
    if (download_ready_slot == slot) {
        download_ready_slot = -1;
    }
    download_slot.state = DownloadSlotState::WRITING;
    download_write_slot = slot;

    auto self            = shared_from_this();
    auto buf             = download_slot.buf;
    const size_t expected = buf->size();
    boost::asio::async_write(in_socket, buf->data(),
      tp::bind_mem_alloc([this, self, buf, slot, expected](const boost::system::error_code error, size_t length) {
          download_write_done(slot, error, length, expected);
      }));
}

void ClientSession::download_write_done(
  int slot, const boost::system::error_code& error, size_t length, size_t expected) {
    auto& download_slot = download_slots[slot];
    if (download_slot.state != DownloadSlotState::WRITING || download_write_slot != slot) {
        return;
    }
    download_write_slot = -1;
    download_slot.state = DownloadSlotState::EMPTY;
    download_slot.buf->consume_all();

    if (status == DESTROY) {
        return;
    }
    if (error || length != expected) {
        if (error != boost::asio::error::operation_aborted) {
            output_debug_info_ec(error);
        }
        destroy();
        return;
    }
    if (download_ready_slot != -1) {
        const int ready_slot = download_ready_slot;
        download_ready_slot  = -1;
        download_write(ready_slot);
    }
    if (download_terminal_pending) {
        download_finish();
    } else {
        download_read();
    }
}

void ClientSession::download_finish() {
    if (!download_terminal_pending || download_read_slot != -1 || download_write_slot != -1 ||
        download_ready_slot != -1) {
        return;
    }
    if (download_terminal_error && download_terminal_error != boost::asio::error::eof &&
        download_terminal_error != boost::asio::error::operation_aborted) {
        output_debug_info_ec(download_terminal_error);
    }
    destroy();
}

void ClientSession::out_async_write(std::shared_ptr<ReadBufWithGuard> buf) {

    _write_data_to_file_DEBUG(get_session_id(), "ClientSession_out_async_write", buf);

    auto self = shared_from_this();
    if (pipeline_session && get_pipeline_component().is_using_pipeline()) {
        get_service()->session_async_send_to_pipeline(
          *this, PipelineRequest::DATA, streambuf_to_string_view(*buf), 
          tp::bind_mem_alloc([this, self](const boost::system::error_code error) {
              if (error) {
                  output_debug_info_ec(error);
                  destroy();
                  return;
              }
              out_sent();
          }));
    } else {
        
        tp::vector<tp::string> flushes;
        if (!padding.encode(buf->to_string_view(), padding_request, flushes)) {
            destroy();
            return;
        }
        padding_request = false;
        upload_pending = true;
        client_padding_write(m_out, std::move(flushes),
          [this, self](const boost::system::error_code error, size_t) {
              upload_pending = false;
              if (padding_retry_pending) {
                  reconnect_legacy();
                  return;
              }
              if (error) {
                  if (retry_legacy()) return;
                  output_debug_info_ec(error);
                  destroy();
                  return;
              }
              out_sent();
          });
    }
}

void ClientSession::udp_async_read() {
    udp_read_buf.begin_read(__FILE__, __LINE__);
    udp_read_buf.consume_all();
    auto self = shared_from_this();
    udp_socket.async_receive_from(udp_read_buf.prepare(get_config().get_udp_recv_buf()), udp_recv_endpoint,
      tp::bind_mem_alloc([this, self](const boost::system::error_code error, size_t length) {
          udp_read_buf.end_read();
          if (error == boost::asio::error::operation_aborted) {
              return;
          }
          if (error) {
              output_debug_info_ec(error);
              destroy();
              return;
          }
          udp_read_buf.commit(length);
          udp_recv(udp_read_buf, udp_recv_endpoint);
      }));
}

void ClientSession::udp_async_write(const std::string_view& data, const udp::endpoint& endpoint) {
    auto self      = shared_from_this();
    auto data_copy = get_service()->get_sending_data_allocator().allocate(data);
    udp_socket.async_send_to(
      data_copy->data(), endpoint, tp::bind_mem_alloc([this, self, data_copy](const boost::system::error_code error, size_t) {
          get_service()->get_sending_data_allocator().free(data_copy);
          if (error) {
              output_debug_info_ec(error);
              destroy();
              return;
          }
          udp_sent();
      }));
}

static const int socks_version = 5;

static inline bool socks5_is_invalid_handshake_data(const std::string_view& data) {
    const size_t min_length = 2;
    return data.length() < min_length || data[0] != socks_version ||
           data.length() != (unsigned int)(unsigned char)data[1] + min_length;
}

static inline bool socks5_is_invalid_quest_data(const std::string_view& data) {
    const size_t min_length = 7;
    return data.length() < min_length || data[0] != socks_version || data[2] != 0;
}

static const tp::string socks5_handshake_reply_failed("\x05\xff", 2);
static const tp::string socks5_handshake_reply_succ("\x05\x00", 2);
static const tp::string socks5_request_reply_failed("\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00", 10);
static const tp::string socks5_request_reply_succ_header("\x05\x00\x00", 3);

void ClientSession::in_recv(std::shared_ptr<ReadBufWithGuard> buf) {
    _write_data_to_file_DEBUG("ClientSession::in_recv status: " + tp::to_string((int)status) +
                              " session_id: " + tp::to_string(get_session_id()) + " length: " + tp::to_string(data.length()) +
                              " checksum: " + tp::to_string(get_checksum(data)));
    _write_data_to_file_DEBUG(get_session_id(), "ClientSession_in_recv", data);

    switch (status) {
        case HANDSHAKE: {
            if (socks5_is_invalid_handshake_data(*buf)) {
                _log_with_endpoint(
                  get_in_endpoint(), "session_id: " + tp::to_string(get_session_id()) + " unknown protocol", Log::ERROR);
                destroy();
                return;
            }
            const auto data = buf->to_string_view();
            bool has_method = false;
            for (int i = 2; i < data[1] + 2; ++i) {
                if (data[i] == 0) {
                    has_method = true;
                    break;
                }
            }
            if (!has_method) {
                _log_with_endpoint(get_in_endpoint(),
                  "session_id: " + tp::to_string(get_session_id()) + " unsupported auth method", Log::ERROR);
                in_async_write(socks5_handshake_reply_failed);
                status = INVALID;
                return;
            }
            in_async_write(socks5_handshake_reply_succ);
            break;
        }
        case REQUEST: {
            if (socks5_is_invalid_quest_data(*buf)) {
                _log_with_endpoint(
                  get_in_endpoint(), "session_id: " + tp::to_string(get_session_id()) + " bad request", Log::ERROR);
                destroy();
                return;
            }
            out_write_buf.consume(out_write_buf.size());
            const auto data = buf->to_string_view();
            streambuf_append(out_write_buf, get_config().get_password().cbegin()->first);
            streambuf_append(out_write_buf, "\r\n");
            streambuf_append(out_write_buf, data[1]);
            streambuf_append(out_write_buf, data.substr(3));
            streambuf_append(out_write_buf, "\r\n");

            TrojanRequest req;
            if (req.parse(streambuf_to_string_view(out_write_buf)) == -1) {
                _log_with_endpoint(
                  get_in_endpoint(), "session_id: " + tp::to_string(get_session_id()) + " unsupported command", Log::ERROR);
                in_async_write(socks5_request_reply_failed);
                status = INVALID;
                return;
            }

            if (req.address.address_type != SOCKS5Address::DOMAINNAME) {
                boost::system::error_code ec;
                auto endpoint = make_udp_endpoint_safe(req.address.address, req.address.port, ec);
                if (ec) {
                    _log_with_endpoint(endpoint,
                      "session_id: " + tp::to_string(get_session_id()) + " cannot make address " +
                        format_host_port(req.address.address, req.address.port) + ec.message(),
                      Log::ERROR);
                    in_async_write(socks5_request_reply_failed);
                    status = INVALID;
                    return;
                }
            }

            set_udp_forward_session(req.command == TrojanRequest::UDP_ASSOCIATE);
            if (is_udp_forward_session()) {
                udp_timer_async_wait();
                auto endpoint = udp::endpoint(in_socket.local_endpoint().address(), 0);
                boost::system::error_code ec;
                udp_socket.open(endpoint.protocol(), ec);
                if (ec) {
                    output_debug_info();
                    destroy();
                    return;
                }
                set_udp_send_recv_buf((int)udp_socket.native_handle(), get_config().get_udp_socket_buf());
                udp_socket.bind(endpoint);

                _log_with_endpoint(get_in_endpoint(),
                  "session_id: " + tp::to_string(get_session_id()) + " requested UDP associate to " +
                    format_host_port(req.address.address, req.address.port) + ", open UDP socket " +
                    format_ip_endpoint(udp_socket.local_endpoint()) + " for relay",
                  Log::INFO);

                udp_send_buf.consume(udp_send_buf.size());
                streambuf_append(udp_send_buf, socks5_request_reply_succ_header);
                SOCKS5Address::generate(udp_send_buf, udp_socket.local_endpoint());

                in_async_write(streambuf_to_string_view(udp_send_buf));
            } else {
                _log_with_endpoint(get_in_endpoint(),
                  "session_id: " + tp::to_string(get_session_id()) + " requested connection to " +
                    format_host_port(req.address.address, req.address.port),
                  Log::INFO);
                const tcp::endpoint local_ep = in_socket.local_endpoint();
                tp::streambuf reply_buf;
                streambuf_append(reply_buf, socks5_request_reply_succ_header);
                SOCKS5Address::generate(reply_buf, udp::endpoint(local_ep.address(), local_ep.port()));
                in_async_write(streambuf_to_string_view(reply_buf));
            }

            break;
        }
        case CONNECT: {
            get_stat().inc_sent_len(buf->size());
            first_packet_recv = true;
            const tp::streambuf& append = *buf;
            streambuf_append(out_write_buf, append);
            break;
        }
        case FORWARD: {
            get_stat().inc_sent_len(buf->size());
            out_async_write(buf);
            break;
        }
        case UDP_FORWARD: {
            _log_with_endpoint(get_in_endpoint(),
              "session_id: " + tp::to_string(get_session_id()) + " unexpected data from TCP port", Log::ERROR);
            destroy();
            break;
        }
        default:
            break;
    }
}

void ClientSession::in_sent() {
    switch (status) {
        case HANDSHAKE: {
            status = REQUEST;
            in_async_read();
            break;
        }
        case REQUEST: {
            status = CONNECT;
            request_remote();
            break;
        }
        case FORWARD: {
            out_async_read();
            break;
        }
        case INVALID: {
            output_debug_info();
            destroy();
            break;
        }
        default:
            break;
    }
}

void ClientSession::request_remote() {
    auto self = shared_from_this();
    auto remote_init_cb = [this, self](bool via_pipeline) {
        if (status == DESTROY) {
            return;
        }
        pipeline_session = via_pipeline;
        padding.begin(get_config().get_remote_addr(), static_cast<uint16_t>(get_config().get_remote_port()),
                      !via_pipeline && !is_udp_forward_session() && get_config().get_ssl().padding,
                      get_config().get_ssl().padding_bytes, get_config().get_ssl().padding_flushes);
        padding_request = true;

        boost::system::error_code ec;
        if (is_udp_forward_session()) {
            if (!first_packet_recv) {
                udp_socket.cancel(ec);
            }
            status = UDP_FORWARD;
            in_async_read(); // detect ctrl TCP close → destroy() → FIN on QUIC stream
        } else {
            if (!first_packet_recv) {
                in_socket.cancel(ec);
            }
            status = FORWARD;
        }

        out_async_read();
        out_async_write(get_in_read_buf(&out_write_buf));
    };

    bool pipeline_assigned = get_pipeline_component().is_using_pipeline();
    bool try_quic_first = false;
    const bool disable_tcp = get_config().get_quic().debug_disable_tcp;

#ifdef ENABLE_QUIC
    auto& quic_config = get_config().get_quic();
    if(quic_config.enabled){
        auto quic_client = get_service()->get_quic_client();
        if (quic_client) {
            if (quic_client->is_connected() || quic_client->is_connecting()) {
                try_quic_first = true;
            } else {
                get_service()->reconnect_quic_client();
                quic_client = get_service()->get_quic_client();
                try_quic_first = quic_client && quic_client->is_usable();
            }
        }
    }
    
    if (try_quic_first || quic_config.debug_disable_tcp) {
        pipeline_assigned = false;
    }
#endif

    if (try_quic_first) {
        // Lazily create the outbound transport on first use so that in_ep is available.
        if (!m_out) {
            m_out = create_outbound_transport(
                get_service()->get_io_context(),
                m_ssl_ctx,
                get_config(),
                get_in_endpoint(),
                get_service()->get_quic_client(), get_service()->get_address_preference());
        }
        m_out->async_connect(
            get_config().get_remote_addr(),
            static_cast<uint16_t>(get_config().get_remote_port()),
            [remote_init_cb]() { remote_init_cb(false); },
            [this, self, remote_init_cb]() {
                if (status == DESTROY) {
                    return;
                }
                if (m_out && m_out->is_via_quic()) {
                    const bool can_fallback = get_config().get_experimental().pipeline_num > 0 &&
                                              !get_config().get_quic().debug_disable_tcp;
                    _log_with_endpoint(get_in_endpoint(),
                        "session_id: " + tp::to_string(get_session_id()) +
                        " QUIC stream open failed, falling back to " +
                        (can_fallback ? "pipeline" : "destroy"),
                        Log::WARN);
                    m_out->cancel();
                    m_out->close();
                    m_out.reset();
                    if (can_fallback) {
                        get_service()->bind_session_to_pipeline(self,
                            [this, self, remote_init_cb](const boost::system::error_code& error) {
                                if (error || status == DESTROY) {
                                    destroy();
                                    return;
                                }
                                remote_init_cb(true);
                            });
                    } else {
                        destroy();
                    }
                } else {
                    destroy();
                }
            });
        return;
    }

    if (disable_tcp) {
        destroy();
        return;
    }

    if (pipeline_assigned) {
        remote_init_cb(true);
    } else if (get_config().get_quic().enabled && get_config().get_experimental().pipeline_num > 0) {
        get_service()->bind_session_to_pipeline(self,
            [this, self, remote_init_cb](const boost::system::error_code& error) {
                if (error || status == DESTROY) {
                    destroy();
                    return;
                }
                remote_init_cb(true);
            });
    } else {
        // Lazily create the outbound transport on first use so that in_ep is available.
        if (!m_out) {
            m_out = create_outbound_transport(
                get_service()->get_io_context(),
                m_ssl_ctx,
                get_config(),
                get_in_endpoint(),
                get_service()->get_quic_client(), get_service()->get_address_preference());
        }
        m_out->async_connect(
            get_config().get_remote_addr(),
            static_cast<uint16_t>(get_config().get_remote_port()),
            [remote_init_cb]() { remote_init_cb(false); },
            [this, self]() { destroy(); });
    }
}

bool ClientSession::retry_legacy() {
    tp::string request;
    if (status == DESTROY || !padding.fallback(request)) return false;
    out_write_buf.consume(out_write_buf.size());
    streambuf_append(out_write_buf, request);
    padding_retry_pending = true;
    boost::system::error_code ec;
    if (local_read_pending) in_socket.cancel(ec);
    m_out->cancel();
    m_out->close();
    reconnect_legacy();
    return true;
}

void ClientSession::reconnect_legacy() {
    if (!padding_retry_pending || upload_pending || local_read_pending || download_read_slot != -1 || status == DESTROY) return;
    padding_retry_pending = false;
    m_out.reset();
    status = CONNECT;
    // Original destination header and pre-DATA application bytes remain in out_write_buf.
    request_remote();
}

void ClientSession::out_recv(const std::string_view& data, size_t ack_count) {
    _write_data_to_file_DEBUG("ClientSession::out_recv session_id: " + tp::to_string(get_session_id()) +
                              " length: " + tp::to_string(data.length()) + " checksum: " + tp::to_string(get_checksum(data)));
    _write_data_to_file_DEBUG(get_session_id(), "ClientSession_out_recv", data);
    if (status == FORWARD) {
        get_stat().inc_recv_len(data.length());
        in_async_write(data, ack_count);
    } else if (status == UDP_FORWARD) {
        streambuf_append(udp_data_buf, data);
        udp_sent();
    }
}

void ClientSession::out_sent() {
    if (status == FORWARD) {
        in_async_read();
    } else if (status == UDP_FORWARD) {
        udp_async_read();
    }
}

void ClientSession::udp_recv(const std::string_view& data, const udp::endpoint&) {
    if (data.length() == 0) {
        return;
    }
    if (data.length() < 3 || data[0] != 0 || data[1] != 0 || data[2] != 0) {
        _log_with_endpoint(
          udp_recv_endpoint, "session_id: " + tp::to_string(get_session_id()) + " bad UDP packet", Log::ERROR);
        destroy();
        return;
    }
    SOCKS5Address address;
    size_t address_len = 0;
    bool is_addr_valid = address.parse(data.substr(3), address_len);
    if (!is_addr_valid) {
        _log_with_endpoint(
          udp_recv_endpoint, "session_id: " + tp::to_string(get_session_id()) + " bad UDP packet", Log::ERROR);
        destroy();
        return;
    }
    udp_timer_async_wait();

    size_t length = data.length() - 3 - address_len;
    get_stat().inc_sent_len(length);

    _log_with_endpoint(udp_recv_endpoint, "session_id: " + tp::to_string(get_session_id()) +
                                            " sent a UDP packet of length " + tp::to_string(length) + " bytes to " +
                                            format_host_port(address.address, address.port));

    if (status == CONNECT) {
        first_packet_recv = true;

        // same as UDPacket::generate:
        streambuf_append(out_write_buf, data.substr(3, address_len));
        streambuf_append(out_write_buf, char(uint8_t(length >> one_byte_shift_8_bits)));
        streambuf_append(out_write_buf, char(uint8_t(length & one_byte_mask_0xFF)));
        streambuf_append(out_write_buf, "\r\n");
        streambuf_append(out_write_buf, data.substr(address_len + 3));

    } else if (status == UDP_FORWARD) {
        udp_recv_buf.consume(udp_recv_buf.size());

        // same as UDPacket::generate:
        streambuf_append(udp_recv_buf, data.substr(3, address_len));
        streambuf_append(udp_recv_buf, char(uint8_t(length >> one_byte_shift_8_bits)));
        streambuf_append(udp_recv_buf, char(uint8_t(length & one_byte_mask_0xFF)));
        streambuf_append(udp_recv_buf, "\r\n");
        streambuf_append(udp_recv_buf, data.substr(address_len + 3));


        out_async_write(get_in_read_buf(&udp_recv_buf));
    }
}

void ClientSession::udp_sent() {
    if (status == UDP_FORWARD) {
        udp_timer_async_wait();
        auto parse_data = streambuf_to_string_view(udp_data_buf);
        UDPPacket packet;
        size_t packet_len    = 0;
        bool is_packet_valid = packet.parse(parse_data, packet_len);
        if (!is_packet_valid) {
            if (udp_data_buf.size() > MAX_BUF_LENGTH) {
                _log_with_endpoint(
                  udp_recv_endpoint, "session_id: " + tp::to_string(get_session_id()) + " UDP packet too long", Log::ERROR);
                destroy();
                return;
            }
            out_async_read();
            return;
        }

        _log_with_endpoint(udp_recv_endpoint,
          "session_id: " + tp::to_string(get_session_id()) + " received a UDP packet of length " +
            tp::to_string(packet.length) + " bytes from " +
            format_host_port(packet.address.address, packet.address.port));

        SOCKS5Address address;
        size_t address_len = 0;
        bool is_addr_valid = address.parse(parse_data, address_len);
        if (!is_addr_valid) {
            _log_with_endpoint(udp_recv_endpoint,
              "session_id: " + tp::to_string(get_session_id()) + " udp_sent: invalid UDP packet address", Log::ERROR);
            destroy();
            return;
        }

        udp_send_buf.consume(udp_send_buf.size());
        streambuf_append(udp_send_buf, (const uint8_t*)"\x00\x00\x00", 3);
        streambuf_append(udp_send_buf, udp_data_buf, 0, address_len);
        streambuf_append(udp_send_buf, packet.payload);

        get_stat().inc_recv_len(packet.length);
        udp_async_write(streambuf_to_string_view(udp_send_buf), udp_recv_endpoint);

        udp_data_buf.consume(packet_len);
    }
}

void ClientSession::destroy(bool pipeline_call /*= false*/) {
    if (status == DESTROY) {
        return;
    }
    status = DESTROY;

    _log_with_endpoint(get_in_endpoint(),
      "session_id: " + tp::to_string(get_session_id()) + " disconnected, " + get_stat().to_string(), Log::INFO);

    boost::system::error_code ec;
    get_resolver().cancel();

    if (in_socket.is_open()) {
        in_socket.cancel(ec);
        in_socket.shutdown(tcp::socket::shutdown_both, ec);
        in_socket.close(ec);
    }

    udp_timer_cancel();
    if (udp_socket.is_open()) {
        udp_socket.cancel(ec);
        udp_socket.close(ec);
    }

    if (m_out) {
        m_out->cancel();
        m_out->close();
    }

    if (!pipeline_call && pipeline_session && get_pipeline_component().is_using_pipeline()) {
        get_service()->session_destroy_in_pipeline(*this);
    }
}
