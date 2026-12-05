
/*
 * This file is part of the Trojan Plus project.
 * Trojan is an unidentifiable mechanism that helps you bypass GFW.
 * Trojan Plus is derived from original trojan project and writing
 * for more experimental features.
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

#include "tun/tunproxysession.h"

#include <lwipopts.h>
#include <ostream>
#include <string>

#include "core/service.h"
#include "core/utils.h"
#include "proto/trojanrequest.h"
#include "proto/udppacket.h"
#include "mem/memallocator.h"

using namespace boost::asio::ip;

TUNProxySession::TUNProxySession(Service* _service, bool _is_udp)
    : TUNSession(_service, _is_udp),
      m_out_socket(_service->get_io_context(), _service->get_ssl_context()),
      m_out_resolver(_service->get_io_context()) {

    _guard;
    set_session_name("TUNProxySession");
    get_pipeline_component().allocate_session_id();

    m_sending_data_cache.set_is_connected_func([this]() { return !is_destroyed() && m_connected; });
    m_sending_data_cache.set_async_writer([this](const tp::streambuf& data, SentHandler&& handler) {
        _guard;
        auto self = shared_from_this();
        boost::asio::async_write(
          m_out_socket, data.data(), tp::bind_mem_alloc([this, self, handler](const boost::system::error_code error, size_t length) {
              _guard;

              if (!m_destroyed) udp_timer_async_wait();

              if (error) {
                  output_debug_info_ec(error);
                  destroy();
              }

              get_stat().inc_sent_len(length);

              handler(error);

              _unguard;
          }));

        _unguard;
    });

    _unguard;
}

TUNProxySession::~TUNProxySession() { get_pipeline_component().free_session_id(); }

void TUNProxySession::start() {
    _guard;
    udp_timer_async_wait();
    auto self = shared_from_this();
    auto cb   = [this, self]() {
        _guard;
        if (m_destroyed) return;
        m_connected = true;
        m_padding.begin(get_config().get_remote_addr(), static_cast<uint16_t>(get_config().get_remote_port()),
                        !get_pipeline_component().is_using_pipeline() && !is_udp_forward_session() && get_config().get_ssl().padding,
                        get_config().get_ssl().padding_bytes, get_config().get_ssl().padding_flushes);
        m_padding_request = true;

        if (m_out && m_out->is_via_quic()) {
            auto note_str = "TUNProxySession session_id: " + tp::to_string(get_session_id()) + " started via QUIC";
            if (is_udp_forward_session()) {
                _log_with_endpoint(m_local_addr_udp, note_str, Log::INFO);
            } else {
                _log_with_endpoint(m_local_addr, note_str, Log::INFO);
            }
        } else if (get_pipeline_component().is_using_pipeline()) {
            auto note_str = "TUNProxySession session_id: " + tp::to_string(get_session_id()) + " started in pipeline";
            if (is_udp_forward_session()) {
                _log_with_endpoint(m_local_addr_udp, note_str, Log::INFO);
            } else {
                _log_with_endpoint(m_local_addr, note_str, Log::INFO);
            }
        } else {
            boost::system::error_code ec;
            auto endpoint = m_out_socket.next_layer().local_endpoint(ec);
            _log_with_endpoint(
              endpoint, "TUNProxySession session_id: " + tp::to_string(get_session_id()) + " started", Log::INFO);
        }
        auto insert_pwd = [this]() {
            _guard;
            if (is_udp_forward_session()) {
                streambuf_append(
                  m_send_buf, TrojanRequest::generate(get_config().get_password().cbegin()->first,
                                get_config().get_tun().redirect_local ? LOCALHOST_IP_ADDRESS
                                                                      : m_remote_addr_udp.address().to_string().c_str(),
                                m_remote_addr_udp.port(), false));
            } else {
                auto remote_addr = m_remote_addr.address().to_string();
                if (get_config().get_tun().redirect_local) {
                    _log_with_date_time(remote_addr + " redirect to local for test");
                    remote_addr = LOCALHOST_IP_ADDRESS;
                }
                streambuf_append(m_send_buf, TrojanRequest::generate(get_config().get_password().cbegin()->first,
                                               remote_addr.c_str(), m_remote_addr.port(), true));
            }
            _unguard;
        };

        if (m_replaying) {
            m_replaying = false;
        } else if (m_send_buf.size() > 0) {
            tp::streambuf tmp_buf;
            streambuf_append(tmp_buf, m_send_buf);
            m_send_buf.consume(m_send_buf.size());
            insert_pwd();
            streambuf_append(m_send_buf, tmp_buf);
        } else {
            insert_pwd();
        }

        out_async_send_impl(streambuf_to_string_view(m_send_buf), [this](boost::system::error_code ec) {
            _guard;

            if (ec) {
                output_debug_info_ec(ec);
                destroy();
                return;
            }
            if (!m_wait_connected_handler.empty()) {
                // Drain a local copy: a handler may re-enter the session and touch the member.
                decltype(m_wait_connected_handler) handlers;
                std::swap(handlers, m_wait_connected_handler);
                for (auto& h : handlers) {
                    h(boost::system::error_code());
                }
            }
            out_async_read();

            _unguard;
        }, true);
        m_send_buf.consume(m_send_buf.size());

        _unguard;
    };

    bool try_quic_first = false;
    const bool disable_tcp = get_config().get_quic().debug_disable_tcp;

#ifdef ENABLE_QUIC
    auto& quic_config = get_config().get_quic();
    if (quic_config.enabled) {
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

    bool force_no_pipeline = try_quic_first;
#else
    bool force_no_pipeline = false;
#endif

    auto do_pipeline_or_tls = [this, self, cb, force_no_pipeline]() {
        if (!force_no_pipeline && get_pipeline_component().is_using_pipeline()) {
            cb();
        } else {
            auto in_ep = is_udp_forward_session() ? tcp::endpoint(m_local_addr_udp.address(), m_local_addr_udp.port()) : m_local_addr;
            m_out = create_outbound_transport(get_service()->get_io_context(), get_service()->get_ssl_context(),
                                             get_config(), in_ep, nullptr, get_service()->get_address_preference());
            m_out->async_connect(get_config().get_remote_addr(), static_cast<uint16_t>(get_config().get_remote_port()),
                                 cb, [this, self]() { destroy(); });
        }
    };

    if (try_quic_first) {
        auto in_ep = is_udp_forward_session()
            ? boost::asio::ip::tcp::endpoint(m_local_addr_udp.address(), m_local_addr_udp.port())
            : m_local_addr;
        m_out = create_outbound_transport(
            get_service()->get_io_context(),
            get_service()->get_ssl_context(),
            get_config(),
            in_ep,
            get_service()->get_quic_client(), get_service()->get_address_preference());

        m_out->async_connect(
            get_config().get_remote_addr(),
            static_cast<uint16_t>(get_config().get_remote_port()),
            cb,
            [this, self, cb, do_pipeline_or_tls, disable_tcp]() {
                if (m_out && m_out->is_via_quic()) {
                    _log_with_date_time("TUNProxySession session_id: " +
                        tp::to_string(get_session_id()) +
                        " QUIC stream open failed, falling back to " +
                        (disable_tcp ? "destroy" : "pipeline/TLS"), Log::WARN);
                    m_out->cancel();
                    m_out->close();
                    m_out.reset();
                    if (disable_tcp) {
                        destroy();
                    } else if (get_config().get_experimental().pipeline_num > 0) {
                        get_service()->bind_session_to_pipeline(self,
                          [this, self, cb](const boost::system::error_code& error) {
                              if (error || m_destroyed) {
                                  destroy();
                                  return;
                              }
                              cb();
                          });
                    } else {
                        do_pipeline_or_tls();
                    }
                } else {
                    destroy();
                }
            });
    } else if (disable_tcp) {
        destroy();
    } else {
        do_pipeline_or_tls();
    }

    _unguard;
}

bool TUNProxySession::retry_legacy() {
    tp::string request;
    if (m_destroyed || !m_padding.fallback(request)) return false;
    m_send_buf.consume(m_send_buf.size());
    streambuf_append(m_send_buf, request);
    for (auto& pending : m_out_queue) {
        streambuf_append(m_send_buf, pending.first);
        m_padding_waiters.emplace_back(std::move(pending.second));
    }
    m_out_queue.clear();
    m_padding_retry = true;
    m_connected = false;
    m_out->cancel();
    m_out->close();
    reconnect_legacy();
    return true;
}

void TUNProxySession::reconnect_legacy() {
    if (!m_padding_retry || m_out_writing || m_out_reading || m_destroyed) return;
    m_padding_retry = false;
    m_replaying = true;
    m_out.reset();
    for (auto& handler : m_padding_waiters) m_wait_connected_handler.emplace_back(std::move(handler));
    m_padding_waiters.clear();
    start();
}

void TUNProxySession::destroy(bool pipeline_call) {

    _guard;
    if (m_destroyed) {
        return;
    }
    m_destroyed = true;
    m_out_queue.clear();

    auto note_str =
      "TUNProxySession session_id: " + tp::to_string(get_session_id()) + " disconnected, " + get_stat().to_string();

    if (is_udp_forward_session()) {
        _log_with_endpoint(m_local_addr_udp, note_str, Log::INFO);
    } else {
        _log_with_endpoint(m_local_addr, note_str, Log::INFO);
    }

    m_sending_data_cache.destroy();

    m_wait_ack_handler.clear();
    if (m_out) {
        m_out->cancel();
        m_out->close();
        m_out.reset();
    } else {
        m_out_resolver.cancel();
        shutdown_ssl_socket(this, m_out_socket);
    }
    udp_timer_cancel();

    if (!pipeline_call && get_pipeline_component().is_using_pipeline()) {
        get_service()->session_destroy_in_pipeline(*this);
    }

    if (!m_close_from_tundev_flag && m_close_cb) {
        // Move out first. Client destructor clears this member from inside the callback.
        auto close_cb = std::move(m_close_cb);
        close_cb(this);
    }
    _unguard;
}

void TUNProxySession::recv_ack_cmd(size_t ack_count) {
    _guard;
    Session::recv_ack_cmd(ack_count);

    while (ack_count-- > 0) {
        if (!m_wait_ack_handler.empty()) {
            m_wait_ack_handler.front()(boost::system::error_code());
            m_wait_ack_handler.pop_front();
        } else {
            break;
        }
    }
    _unguard;
}

void TUNProxySession::drain_out_queue() {
    if (m_destroyed || m_padding_retry || m_out_writing || m_out_queue.empty()) return;
    auto pending = std::move(m_out_queue.front());
    m_out_queue.pop_front();
    out_async_send_impl(pending.first, std::move(pending.second));
}

void TUNProxySession::out_async_send_impl(const std::string_view& data_to_send, SentHandler&& _handler, bool is_start) {
    _guard;

    if (get_pipeline_component().is_using_pipeline()) {
        auto data_sending_len = data_to_send.length();
        auto self             = shared_from_this();
        get_service()->session_async_send_to_pipeline(*this, PipelineRequest::DATA, data_to_send,
          tp::bind_mem_alloc([this, self, _handler, data_sending_len](const boost::system::error_code error) {
              if (!m_destroyed) udp_timer_async_wait();
              if (error) {
                  output_debug_info_ec(error);
                  destroy();
              } else {
                  get_stat().inc_sent_len(data_sending_len);

                  if (!is_udp_forward_session()) {
                      if (!get_pipeline_component().pre_call_ack_func()) {
                          m_wait_ack_handler.emplace_back(_handler);
                          _log_with_endpoint_DEBUG(
                            m_local_addr, "session_id: " + tp::to_string(get_session_id()) +
                                            " cannot TUNProxySession::out_async_send ! Is waiting for ack");
                          return;
                      }
                      _log_with_endpoint_DEBUG(
                        m_local_addr, "session_id: " + tp::to_string(get_session_id()) +
                                        " permit to TUNProxySession::out_async_send ! ack:" +
                                        tp::to_string(get_pipeline_component().pipeline_ack_counter));
                  }
              }
              _handler(error);
          }));
    } else {
        if (m_out) {
            if (m_out_writing) {
                m_out_queue.emplace_back(tp::string(data_to_send.data(), data_to_send.size()), std::move(_handler));
                return;
            }
            tp::vector<tp::string> flushes;
            if (!m_padding.encode(data_to_send, m_padding_request, flushes)) {
                destroy();
                _handler(boost::asio::error::fault);
                return;
            }
            m_padding_request = false;
            _assert(m_out_writing == 0);
            ++m_out_writing;
            auto self        = shared_from_this();
            auto data_len    = data_to_send.length();
            client_padding_write(m_out, std::move(flushes),
              tp::bind_mem_alloc([this, self, _handler, data_len, is_start](boost::system::error_code ec, size_t) {
                  _guard;
                  --m_out_writing;
                  if (!m_destroyed) udp_timer_async_wait();
                  if (m_padding_retry || (ec && m_padding.enabled())) {
                      // Only user write handlers are replayed after the legacy reconnect. The start handler
                      // belongs to this superseded attempt: start() builds a new one for the retried
                      // connection, and replaying the old one would drain the waiters and call
                      // out_async_read() a second time (and, queued as its own waiter, call itself).
                      if (!is_start) m_padding_waiters.emplace_back(_handler);
                      if (m_padding_retry || retry_legacy()) {
                          reconnect_legacy();
                          return;
                      }
                      if (!is_start) m_padding_waiters.pop_back();
                  }
                  if (ec) {
                      output_debug_info_ec(ec);
                      destroy();
                  } else {
                      get_stat().inc_sent_len(data_len);
                  }
                  drain_out_queue();
                  _handler(ec);
                  _unguard;
              }));
        } else {
            m_sending_data_cache.push_data(
              [&](tp::streambuf& buf) { streambuf_append(buf, data_to_send); }, std::move(_handler));
        }
    }

    _unguard;
}
void TUNProxySession::out_async_send(const uint8_t* _data, size_t _length, SentHandler&& _handler) {
    _guard;
    if (!m_connected) {
        if (m_send_buf.size() < std::numeric_limits<uint16_t>::max()) {
            if (is_udp_forward_session()) {
                UDPPacket::generate(m_send_buf,
                  get_config().get_tun().redirect_local ? get_redirect_local_remote_addr() : m_remote_addr_udp,
                  std::string_view((const char*)_data, _length));
            } else {
                streambuf_append(m_send_buf, _data, _length);
            }
            m_wait_connected_handler.emplace_back(_handler);
        } else {
            output_debug_info();
            destroy();
        }
    } else {
        if (is_udp_forward_session()) {
            // Datagrams are read from the TUN device with no backpressure. In pipeline mode they all go into the
            // pipeline's send queue, which is shared with every TCP session on that pipeline: an unbounded UDP flood
            // piles up there (hundreds of MB on a lossy link) and TCP waits behind it. Drop like a full socket buffer.
            if (get_pipeline_component().is_using_pipeline() && m_udp_inflight >= MAX_UDP_INFLIGHT) {
                _log_with_endpoint_DEBUG(get_udp_local_endpoint(), "session_id: " + tp::to_string(get_session_id()) +
                                                                     " drop UDP packet, in-flight " + tp::to_string(m_udp_inflight));
                _handler(boost::system::error_code());
                return;
            }
            m_send_buf.consume(m_send_buf.size());
            UDPPacket::generate(m_send_buf,
              get_config().get_tun().redirect_local ? get_redirect_local_remote_addr() : m_remote_addr_udp,
              std::string_view((const char*)_data, _length));
            const size_t framed = m_send_buf.size();
            m_udp_inflight += framed;
            out_async_send_impl(streambuf_to_string_view(m_send_buf), [this, framed, h = std::move(_handler)](boost::system::error_code ec) {
                m_udp_inflight -= framed;
                h(ec);
            });
        } else {
            out_async_send_impl(std::string_view((const char*)_data, _length), std::move(_handler));
        }
    }

    _unguard;
}

void TUNProxySession::try_out_async_read() {
    _guard;

    if (is_destroyed()) {
        return;
    }

    if (get_pipeline_component().is_using_pipeline() && !is_udp_forward_session()) {
        auto self = shared_from_this();
        get_service()->session_async_send_to_pipeline(
          *this, PipelineRequest::ACK, "",
          tp::bind_mem_alloc([this, self](const boost::system::error_code error) {
              _guard;
              if (error) {
                  output_debug_info_ec(error);
                  destroy();
                  return;
              }

              out_async_read();
              _unguard;
          }),
          m_read_ack_count);
        m_read_ack_count = 0;
    } else {
        out_async_read();
    }

    _unguard;
}
bool TUNProxySession::recv_buf_ack_sent(uint16_t _length) {
    _guard;

    _assert(!is_udp_forward_session());
    m_recv_buf_ack_length -= _length;

    if (get_pipeline_component().is_using_pipeline() && m_recv_buf_ack_length <= 0) {
        if (get_pipeline_component().is_write_close_future()) {
            output_debug_info();
            destroy();
            return true;
        }

        get_pipeline_component().set_async_writing_data(false);
    }

    return false;

    _unguard;
}

void TUNProxySession::recv_buf_consume(uint16_t _length) {
    _guard;

    _assert(!is_udp_forward_session());
    m_recv_buf.consume(_length);
    if (m_recv_buf.size() == 0) {
        try_out_async_read();
    }

    _unguard;
}

size_t TUNProxySession::parse_udp_packet_data(const std::string_view& data) {
    _guard;

    std::string_view parse_data(data);
    size_t parsed_size = 0;
    for (;;) {
        if (parse_data.empty()) {
            break;
        }

        // parse trojan protocol
        UDPPacket packet;
        size_t packet_len = 0;
        if (!packet.parse(parse_data, packet_len)) {
            if (parse_data.length() > std::numeric_limits<uint16_t>::max()) {
                _log_with_endpoint(get_udp_local_endpoint(), "[tun] error UDPPacket.parse! destroy it.", Log::ERROR);
                destroy();
                break;
            }

            _log_with_endpoint(
              get_udp_local_endpoint(), "[tun] UDPPacket.parse failed! Might need to read more...", Log::WARN);
            break;
        }

        auto write_to_lwip = m_write_to_lwip; // copy: client dtor may clear member mid-call
        if (!write_to_lwip || write_to_lwip(this, &packet.payload) < 0) {
            output_debug_info();
            destroy();
            break;
        }

        parsed_size += packet_len;
        parse_data = parse_data.substr(packet_len);
    }

    return parsed_size;

    _unguard;
}

void TUNProxySession::out_async_read() {
    _guard;

    if (get_pipeline_component().is_using_pipeline()) {
        get_pipeline_component().get_pipeline_data_cache().async_read(
          [this](const std::string_view& data, size_t ack_count) {
              _guard;

              get_stat().inc_recv_len(data.length());

              if (is_udp_forward_session()) {

                  udp_timer_async_wait();

                  if (m_recv_buf.size() == 0) {
                      auto parsed = parse_udp_packet_data(data);
                      if (parsed < data.length()) {
                          streambuf_append(m_recv_buf, data.substr(parsed));
                      }
                  } else {
                      streambuf_append(m_recv_buf, data);
                      auto parsed = parse_udp_packet_data(m_recv_buf);
                      m_recv_buf.consume(parsed);
                  }

                  try_out_async_read();
              } else {
                  m_read_ack_count += ack_count;
                  streambuf_append(m_recv_buf, data);
                  m_recv_buf_ack_length += data.length();

                  get_pipeline_component().set_async_writing_data(true);
                  auto write_to_lwip = m_write_to_lwip; // copy: client dtor may clear member mid-call
                  if (!write_to_lwip || write_to_lwip(this, nullptr) < 0) {
                      output_debug_info();
                      destroy();
                  }
              }

              _unguard;
          });
    } else {
        if (m_out_reading || m_destroyed) return;
        m_out_reading = true;
        m_recv_buf.begin_read(__FILE__, __LINE__);
        auto self = shared_from_this();
        auto on_read = tp::bind_mem_alloc([this, self](const boost::system::error_code error, size_t length) {
            _guard;

            m_recv_buf.end_read();
            m_out_reading = false;
            if (m_padding_retry) {
                reconnect_legacy();
                return;
            }
            if (error) {
                if (retry_legacy()) return;
                output_debug_info_ec(error);
                destroy();
                return;
            }
            m_recv_buf.commit(length);
            if (m_padding.enabled()) {
                tp::string plain;
                const bool valid = m_padding.decode(m_recv_buf.to_string_view(), plain);
                m_recv_buf.consume(m_recv_buf.size());
                if (!valid) {
                    if (!retry_legacy()) destroy();
                    return;
                }
                streambuf_append(m_recv_buf, plain);
                length = plain.size();
                if (!length) {
                    out_async_read();
                    return;
                }
            }
            get_stat().inc_recv_len(length);

            if (is_udp_forward_session()) {
                udp_timer_async_wait();
                auto parsed = parse_udp_packet_data(m_recv_buf);
                m_recv_buf.consume(parsed);

                try_out_async_read();
            } else {
                m_recv_buf_ack_length += length;

                auto write_to_lwip = m_write_to_lwip; // copy: client dtor may clear member mid-call
                if (!write_to_lwip || write_to_lwip(this, nullptr) < 0) {
                    output_debug_info();
                    destroy();
                }
            }

            _unguard;
        });

        if (m_out) {
            m_out->async_read_some(m_recv_buf.prepare(Session::MAX_BUF_LENGTH), std::move(on_read));
        } else {
            m_out_socket.async_read_some(m_recv_buf.prepare(Session::MAX_BUF_LENGTH), std::move(on_read));
        }
    }

    _unguard;
}

bool TUNProxySession::try_to_process_udp(const boost::asio::ip::udp::endpoint& _local,
  const boost::asio::ip::udp::endpoint& _remote, const uint8_t* payload, size_t payload_length) {
    _guard;

    if (is_udp_forward_session()) {
        if (_local == m_local_addr_udp && _remote == m_remote_addr_udp) {
            out_async_send(payload, payload_length, [](boost::system::error_code) {});
            return true;
        }
    }

    return false;
    _unguard;
}