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

#include "lwip_tcp_client.h"

#include <algorithm>
#include <boost/asio/ip/address.hpp>
#include <cstdarg>

#include "core/log.h"
#include "mem/memallocator.h"
#include "tun/lwip_addr.h"

using namespace boost::asio::ip;

lwip_tcp_client::lwip_tcp_client(struct tcp_pcb* _pcb, std::shared_ptr<TUNSession> _session, CloseCallback&& _close_cb)
    : m_pcb(_pcb), m_closed(false), m_aborted(false), m_tun_session(std::move(_session)), m_close_cb(std::move(_close_cb)) {

    _guard;

    // lwIP's local address is the destination the host connected to. Swap it
    // onto the remote endpoint so the Trojan request carries that destination.
    // address_from_lwip unwraps IPv4-mapped IPv6 to ATYP 1.
    m_remote_addr = tcp::endpoint(address_from_lwip(_pcb->local_ip), _pcb->local_port);
    m_local_addr  = tcp::endpoint(address_from_lwip(_pcb->remote_ip), _pcb->remote_port);

    m_tun_session->set_tcp_connect(m_local_addr, m_remote_addr);
    m_tun_session->set_write_to_lwip(
      [this](const TUNSession*, const std::string_view*) { return client_socks_recv_send_out(); });

    m_tun_session->set_close_callback([this](TUNSession* session) {
        if (session->recv_buf_ack_length() == 0) { // need to wait send remain buff
            output_debug_info();
            close_client(false);
        }
    });

    tcp_arg(m_pcb, this);

    // setup handlers
    tcp_err(m_pcb, static_client_err_func);
    tcp_recv(m_pcb, static_client_recv_func);
    tcp_sent(m_pcb, static_client_sent_func);

    client_log("accepted");

    _unguard;
}

lwip_tcp_client::~lwip_tcp_client() {
    // QUIC can keep the session after the last client shared_ptr drops.
    // Clear raw-this callbacks so a later destroy cannot call into freed storage.
    if (m_tun_session) {
        m_tun_session->set_close_callback({});
        m_tun_session->set_write_to_lwip({});
    }
}

void lwip_tcp_client::client_log(const char* fmt, ...) {
    _guard;

    const auto logout_level = Log::INFO;

    if (Log::level <= logout_level) {
        const int buf_size = 256;
        char buf[buf_size];
        int n = snprintf((char*)buf, buf_size, "[lwip] [%s:%d->%s:%d] [pcb:0x%llx session_id: %d] ",
          m_local_addr.address().to_string().c_str(), m_local_addr.port(), m_remote_addr.address().to_string().c_str(),
          m_remote_addr.port(), (unsigned long long)m_pcb, (int)m_tun_session->get_session_id());

        va_list vl;
        va_start(vl, fmt);
        vsnprintf(buf + n, buf_size - n, fmt, vl);
        va_end(vl);

        _log_with_date_time(buf, logout_level);
    }

    _unguard;
}

void lwip_tcp_client::client_err_func(err_t err) {
    _guard;

    client_log("client_err_func (%d)", (int)err);

    // do NOT call close_client with tcp_close/tcp_abort, otherwise it will _assert to free double
    // this client_err_func will be called by lwip and then lwip system will be free pcb
    close_session();
    release_client(false);

    _unguard;
}

err_t lwip_tcp_client::client_recv_func(struct tcp_pcb*, struct pbuf* p, err_t err) {
    _guard;

    if (m_aborted) {
        return ERR_ABRT;
    }

    if (p == nullptr || err != ERR_OK) {
        client_log("client_recv_func closed (%d)", (int)err);
        close_client(false);
    } else {

        if (m_tun_session->is_destroyed()) {
            client_log("m_tun_session->is_destroyed closed");
            output_debug_info();
            close_client(true);
            return ERR_ABRT;
        }

        _assert(p->tot_len > 0);
        if (p->tot_len > sizeof(send_buf)) {
            return ERR_MEM;
        }

        // copy data to buffer
        auto length = pbuf_copy_partial(p, (void*)send_buf, p->tot_len, 0);
        _assert(length == p->tot_len);
        pbuf_free(p);
        m_sending_len += length;
        // QUIC can complete a write after the client is released.
        m_tun_session->out_async_send((const uint8_t*)send_buf, length,
          [weak = weak_from_this(), length](boost::system::error_code ec) {
              auto client = weak.lock();
              if (!client || !client->m_pcb || client->m_closed || client->m_aborted) {
                  return;
              }
              if (ec) {
                  output_debug_info_ec(ec);
                  client->close_client(true);
              } else {
                  tcp_recved(client->m_pcb, length);
                  client->m_sent_len += length;
              }
          });
    }

    return ERR_OK;

    _unguard;
}

err_t lwip_tcp_client::client_sent_func(struct tcp_pcb*, u16_t len) {
    _guard;

    if (m_aborted) {
        return ERR_ABRT;
    }

    m_recved_len += len;
    if (m_tun_session->recv_buf_ack_sent(len)) {
        // m_tun_session has been destroyed because of is_write_close_future in pipeline mode,
        // and important thing is 'this' pointer has been destroyed too
        return ERR_OK;
    }

    if (m_tun_session->is_destroyed()) {
        if (m_tun_session->recv_buf_ack_length() > 0) {
            if (client_socks_recv_send_out() < 0) {
                return ERR_ABRT;
            }

            return ERR_OK;
        }
        output_debug_info();
        close_client(false);
        return ERR_OK;
    }

    if (client_socks_recv_send_out() < 0) {
        return ERR_ABRT;
    }

    return ERR_OK;

    _unguard;
}

int lwip_tcp_client::client_socks_recv_send_out() {
    _guard;

    if (m_aborted) {
        return -1;
    }

    if (m_closed) {
        return 0;
    }

    auto recv_size = m_tun_session->recv_buf_size();
    if (recv_size == 0) {
        return 0;
    }

    const auto* recv_data = m_tun_session->recv_buf();
    size_t wrote_size     = 0;
    do {

        auto to_write = std::min(recv_size, (size_t)tcp_sndbuf(m_pcb));
        if (to_write == 0) {
            break;
        }

        err_t err = tcp_write(m_pcb, (const void*)(recv_data + wrote_size), (uint16_t)to_write, TCP_WRITE_FLAG_COPY);
        if (err != ERR_OK) {
            if (err == ERR_MEM) {
                break;
            }

            client_log("tcp_write failed (%d)", (int)err);
            close_client(true);
            return -1;
        }

        recv_size -= to_write;
        wrote_size += to_write;
    } while (recv_size > 0);

    // start sending now
    err_t err = tcp_output(m_pcb);
    if (err != ERR_OK) {
        client_log("tcp_output failed (%d)", (int)err);
        close_client(true);
        return -1;
    }

    m_output_len += wrote_size;
    m_tun_session->recv_buf_consume((uint16_t)wrote_size);
    return 0;

    _unguard;
}

void lwip_tcp_client::close_session() {
    _guard;

    if (m_closed || m_aborted) {
        return;
    }

    m_closed = true;

    // remove callbacks
    tcp_err(m_pcb, nullptr);
    tcp_recv(m_pcb, nullptr);
    tcp_sent(m_pcb, nullptr);

    if (!m_tun_session->is_destroyed()) {
        output_debug_info();
        m_tun_session->destroy(false);
    }

    client_log("close_session (output: %u, recved: %u), (sending: %u, sent: %u)", m_output_len, m_recved_len,
      m_sending_len, m_sent_len);

    _unguard;
}

void lwip_tcp_client::close_client(bool _abort, bool _owner_call /*= false*/) {
    _guard;

    if (m_closed || m_aborted) {
        return;
    }

    close_session();

    if (_abort) {
        client_log("close_client abort");
        m_aborted = true;
        tcp_abort(m_pcb);
    } else {
        // free m_pcb
        err_t err = tcp_close(m_pcb);
        client_log("close_client");
        if (err != ERR_OK) {
            client_log("tcp_close failed (%d)", err);
            m_aborted = true;
            // abort the PCB
            tcp_abort(m_pcb);
        }
    }

    release_client(_owner_call);

    _unguard;
}

void lwip_tcp_client::release_client(bool _owner_call /*=false*/) {
    _guard;

    if (m_pcb != nullptr) {
        tcp_arg(m_pcb, nullptr);
        m_pcb = nullptr;

        if (!_owner_call && m_close_cb) {
            // this callback will trigger decontructor
            m_close_cb(this);
        }
    }

    _unguard;
}
