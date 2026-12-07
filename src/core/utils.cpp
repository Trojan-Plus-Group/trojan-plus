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

#include "utils.h"

#include <cerrno>
#include <cstring>
#include <fstream>
#include <gsl/gsl>

#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

#include "core/service.h"
#include "core/version.h"
#include "log.h"
#include "mem/memallocator.h"

using namespace boost::asio::ip;

bool has_ipv6_route(boost::asio::io_context& io, const udp::endpoint& peer) {
    // UDP connect selects a source without sending packets.
    boost::system::error_code ec;
    udp::socket probe(io);
    probe.open(udp::v6(), ec);
    if (ec) return false;
    android_protect_socket(static_cast<int>(probe.native_handle()));
    probe.connect(peer, ec);
    if (ec) return false;
    const auto source = probe.local_endpoint(ec).address();
    return !ec && source.is_v6() && usable_ipv6_source(source.to_v6());
}

AddressPreference::Failure AddressPreference::record_ipv6_failure() {
    const auto failure = ipv6_failed();
    if (failure == Failure::fallback) {
        _log_with_date_time("Server address preference: IPv6 failed 3 times, using IPv4 when available", Log::INFO);
    }
    return failure;
}

void AddressPreference::log_expiry(const char* reason) {
    _log_with_date_time(tp::string("Server address preference: ") + reason, Log::INFO);
}

void AddressPreference::record_ipv4_failure() {
    if (const auto* reason = ipv4_failed()) log_expiry(reason);
}

namespace {
struct ServerConnect : std::enable_shared_from_this<ServerConnect> {
    ServerConnect(boost::asio::io_context& io, const Config::TCPConfig& config,
      std::shared_ptr<AddressPreference> preference, tcp::socket& socket, Log::Level log_level,
      std::function<bool()> cancelled, std::function<void(boost::system::error_code)> handler)
        : timer(io), config(config), preference(std::move(preference)), socket(socket), log_level(log_level),
          cancelled(std::move(cancelled)), handler(std::move(handler)) {}

    void attempt(tcp::endpoint peer, const char* reason) {
        _log_with_date_time("TCP server: connecting to " + format_ip_endpoint(peer) + " (" + reason + ")", log_level);
        boost::system::error_code ec;
        socket.close(ec);
        socket.open(peer.protocol(), ec);
        if (ec) {
            complete(peer, ec);
            return;
        }
        android_protect_socket(static_cast<int>(socket.native_handle()));
        if (config.no_delay) socket.set_option(tcp::no_delay(true), ec);
        if (config.keep_alive) socket.set_option(boost::asio::socket_base::keep_alive(true), ec);
#ifdef TCP_FASTOPEN_CONNECT
        if (config.fast_open) {
            using FastOpen = boost::asio::detail::socket_option::boolean<IPPROTO_TCP, TCP_FASTOPEN_CONNECT>;
            socket.set_option(FastOpen(true), ec);
        }
#endif
        auto self = shared_from_this();
        if (config.connect_time_out > 0) {
            // Don't wait for the OS TCP timeout on a blackholed server address.
            timer.expires_after(std::chrono::seconds(config.connect_time_out));
            timer.async_wait(tp::bind_mem_alloc([self, attempt = generation](boost::system::error_code ec) {
                if (ec || attempt != self->generation || self->cancelled()) return;
                self->timed_out = true;
                self->socket.close(ec);
            }));
        }
        socket.async_connect(peer, tp::bind_mem_alloc([self, peer](boost::system::error_code ec) {
            ++self->generation;
            self->timer.cancel();
            self->complete(peer, self->timed_out ? boost::asio::error::timed_out : ec);
        }));
    }

    void complete(const tcp::endpoint& peer, boost::system::error_code ec) {
        if (cancelled() || ec == boost::asio::error::operation_aborted) {
            handler(boost::asio::error::operation_aborted);
            return;
        }
        if (peer.address().is_v6()) {
            if (ec) preference->record_ipv6_failure();
            else preference->ipv6_succeeded();
        } else if (track_ipv4) {
            if (ec) preference->record_ipv4_failure();
            else preference->ipv4_succeeded();
        }
        if (ec && alternate) {
            const auto next = *alternate;
            alternate.reset();
            timed_out = false;
            attempt(next, "other family after TCP connect failure");
            return;
        }
        handler(ec);
    }

    boost::asio::steady_timer timer;
    const Config::TCPConfig config;
    std::shared_ptr<AddressPreference> preference;
    tcp::socket& socket;
    Log::Level log_level;
    std::function<bool()> cancelled;
    std::function<void(boost::system::error_code)> handler;
    std::optional<tcp::endpoint> alternate;
    unsigned generation{0};
    bool timed_out{false};
    bool track_ipv4{false};
};
} // namespace

void async_connect_server(boost::asio::io_context& io, const Config& config,
  std::shared_ptr<AddressPreference> preference, tcp::resolver& resolver, tcp::socket& socket,
  const tp::string& host, const tp::string& port, Log::Level log_level,
  std::function<bool()> cancelled, std::function<void(boost::system::error_code)> handler) {
    resolver.async_resolve(host, port, tp::bind_mem_alloc([
      &io, &socket, tcp_config = config.get_tcp(), prefer_ipv6 = config.get_prefer_ipv6(), log_level,
      preference = std::move(preference), cancelled = std::move(cancelled), handler = std::move(handler)
    ](boost::system::error_code ec, const tcp::resolver::results_type& results) mutable {
        if (cancelled()) ec = boost::asio::error::operation_aborted;
        if (ec) {
            handler(ec);
            return;
        }
        const auto choice = preference->select(io, prefer_ipv6, results);
        if (!choice.first) {
            handler(boost::asio::error::host_not_found);
            return;
        }
        auto state = TP_MAKE_SHARED(ServerConnect, io, tcp_config, std::move(preference), socket, log_level,
                                    std::move(cancelled), std::move(handler));
        state->alternate = choice.alternate;
        state->track_ipv4 = prefer_ipv6 && choice.alternate.has_value();
        state->attempt(*choice.first, choice.reason);
    }));
}

size_t streambuf_append(tp::streambuf& target, const tp::streambuf& append_buf) {
    auto copied = boost::asio::buffer_copy(target.prepare(append_buf.size()), append_buf.data());
    target.commit(copied);
    return copied;
}

size_t streambuf_append(
  tp::streambuf& target, const tp::streambuf& append_buf, size_t start, size_t n) {
    if (n == 0) {
        return 0;
    }
    auto dest_buffers = target.prepare(n);
    auto src_buffers  = append_buf.data();

    // Use a temporary merged buffer for the source to handle fragmentation with offset
    static thread_local tp::string src_merge_buf;
    if (src_merge_buf.size() < append_buf.size()) {
        src_merge_buf.resize(append_buf.size());
    }
    boost::asio::buffer_copy(boost::asio::buffer(&src_merge_buf[0], append_buf.size()), src_buffers);

    auto copied = boost::asio::buffer_copy(dest_buffers, boost::asio::buffer(src_merge_buf.data() + start, n));
    target.commit(copied);
    return copied;
}

size_t streambuf_append(tp::streambuf& target, const char* append_str) {
    size_t length = std::strlen(append_str);
    if (length == 0) {
        return 0;
    }
    auto copied = boost::asio::buffer_copy(target.prepare(length), boost::asio::buffer(append_str, length));
    target.commit(copied);
    return copied;
}

size_t streambuf_append(tp::streambuf& target, const uint8_t* append_data, size_t append_length) {
    _guard;

    if (append_data == nullptr || append_length == 0) {
        return 0;
    }

    auto copied =
      boost::asio::buffer_copy(target.prepare(append_length), boost::asio::buffer(append_data, append_length));
    target.commit(copied);
    return copied;
    _unguard;
}

size_t streambuf_append(tp::streambuf& target, char append_char) {
    size_t char_length = 1;
    _guard;
    auto cp = gsl::span<char>(static_cast<char*>(boost::asio::buffer_sequence_begin(target.prepare(char_length))->data()), char_length);
    cp[0]   = append_char;
    target.commit(char_length);
    return char_length;
    _unguard;
}

size_t streambuf_append(tp::streambuf& target, const std::string_view& append_data) {
    _guard;
    if (append_data.length() == 0) {
        return 0;
    }
    auto copied = boost::asio::buffer_copy(
      target.prepare(append_data.length()), boost::asio::buffer(append_data.data(), append_data.length()));
    target.commit(copied);
    return copied;
    _unguard;
}

size_t streambuf_append(tp::streambuf& target, const tp::string& append_data) {
    _guard;
    if (append_data.length() == 0) {
        return 0;
    }
    auto copied = boost::asio::buffer_copy(target.prepare(append_data.length()), boost::asio::buffer(append_data));
    target.commit(copied);
    return copied;
    _unguard;
}

std::string_view streambuf_to_string_view(const tp::streambuf& target) {
    _guard;
    auto buffers = target.data();
    std::size_t total_size = boost::asio::buffer_size(buffers);
    if (total_size == 0) {
        return std::string_view();
    }
    auto it = boost::asio::buffer_sequence_begin(buffers);
    if (it->size() == total_size) {
        // single buffer, no need to merge
        return std::string_view(static_cast<const char*>(it->data()), total_size);
    }
    // multiple buffers, need to merge to a ring of thread-local buffers to prevent concurrent/reentrant overwrite
    const int cycle_buffer_num = 2;
    static thread_local tp::string merge_bufs[cycle_buffer_num];
    static thread_local std::size_t next_idx = 0;
    auto& merge_buf = merge_bufs[next_idx];
    next_idx = (next_idx + 1) % cycle_buffer_num;

    merge_buf.resize(total_size);
    boost::asio::buffer_copy(boost::asio::buffer(&merge_buf[0], total_size), buffers);
    return std::string_view(merge_buf.data(), total_size);
    _unguard;
}

unsigned short get_checksum(const std::string_view& str) {
    _guard;

    unsigned int sum = 0;
    // clang-tidy advice failed:
    // compiling error in MSVC if change it into type "const auto*", error message:
    //  cannot deduce type for 'const auto *' from 'std::_String_view_iterator<_Traits>'
    auto body_iter = str.cbegin();
    while (body_iter != str.cend()) {
        sum += (static_cast<uint8_t>(*body_iter++) << one_byte_shift_8_bits);
        if (body_iter != str.end()) {
            sum += static_cast<uint8_t>(*body_iter++);
        }
    }

    return static_cast<unsigned short>(sum);
    _unguard;
}

unsigned short get_checksum(const tp::string& str) { return get_checksum(std::string_view(str)); }

unsigned short get_checksum(const tp::streambuf& buf) { return get_checksum(streambuf_to_string_view(buf)); }

int get_hashCode(const tp::string& str) {
    _guard;
    const unsigned int hash_code_magic_number = 31;
    unsigned int h                            = 0;
    for (auto c : str) {
        h = hash_code_magic_number * h + static_cast<unsigned int>(c);
    }
    // Preserve the existing signed hash representation without signed overflow.
    int result;
    static_assert(sizeof(result) == sizeof(h));
    std::memcpy(&result, &h, sizeof(result));
    return result;
    _unguard;
}

void write_data_to_file(int id, const tp::string& tag, const std::string_view& data) {
    _guard;
    tp::ofstream file((tag + "_" + tp::to_string(id) + ".data").c_str(), std::ofstream::out | std::ofstream::app);
    file << data;
    file.close();
    _unguard;
}

SendDataCache::SendDataCache() : is_async_sending(false), destroyed(false) {
    _guard;
    is_connected = []() { return true; };

    current_recv_handler = &handler_queue;
    current_recv_queue   = &data_queue;
    _unguard;
}

void SendDataCache::swap_recv() {
    _guard;
    if (current_recv_handler == &handler_queue) {
        current_recv_handler = &handler_queue_other;
        current_recv_queue   = &data_queue_other;
    } else {
        current_recv_handler = &handler_queue;
        current_recv_queue   = &data_queue;
    }
    _unguard;
}

void SendDataCache::destroy() {
    _guard;
    if (destroyed) {
        return;
    }
    destroyed = true;

    for (auto& handler : handler_queue_other) {
        handler(boost::asio::error::broken_pipe);
    }
    handler_queue_other.clear();

    for (auto& handler : handler_queue) {
        handler(boost::asio::error::broken_pipe);
    }
    handler_queue.clear();
    _unguard;
}

void SendDataCache::set_async_writer(AsyncWriter&& writer) { async_writer = std::move(writer); }

void SendDataCache::set_is_connected_func(ConnectionFunc&& func) { is_connected = std::move(func); }

void SendDataCache::insert_data(const std::string_view& data) {
    _guard;
    if (destroyed) {
        return;
    }

    tp::streambuf copy_data_queue;
    streambuf_append(copy_data_queue, *current_recv_queue);
    current_recv_queue->consume(current_recv_queue->size());

    streambuf_append(*current_recv_queue, data);
    streambuf_append(*current_recv_queue, copy_data_queue);

    async_send();
    _unguard;
}

void SendDataCache::push_data(PushDataHandler&& push, SentHandler&& handler) {
    _guard;
    if (destroyed) {
        handler(boost::asio::error::broken_pipe);
        return;
    }

    push(*current_recv_queue);

    current_recv_handler->emplace_back(std::move(handler));
    async_send();
    _unguard;
}

void SendDataCache::async_send() {
    _guard;
    if (current_recv_queue->size() == 0 || !is_connected() || is_async_sending || destroyed) {
        return;
    }

    is_async_sending = true;

    auto* sending_handler = current_recv_handler;
    auto* sending_data    = current_recv_queue;

    swap_recv();

    async_writer(*sending_data, [this, sending_handler, sending_data](const boost::system::error_code ec) {
        _guard;
        for (auto& handler : *sending_handler) {
            handler(ec);
        }
        sending_handler->clear();
        sending_data->consume(sending_data->size());

        // above "sending_handler[i](ec);" might call this async_send std::function back loop,
        // so we must std::set is_async_sending as false after it
        is_async_sending = false;

        if (!ec) {
            async_send();
        }
        _unguard;
    });
    _unguard;
}

DomainMatcher::DomainLinkData* DomainMatcher::insert_domain_seg(
  tp::vector<DomainLinkData>& list, const tp::string& seg) {
    _guard;
    DomainLinkData* link = nullptr;

    auto it = std::find_if(list.begin(), list.end(), [&](const DomainLinkData& d) { return seg == d.suffix; });

    if (it == list.end()) {
        DomainLinkData data{seg};
        list.emplace_back(data);

        link = &(list[list.size() - 1]);
    } else {
        link = &(*it);
    }

    return link;
    _unguard;
}

const DomainMatcher::DomainLinkData* DomainMatcher::find_domain_seg(
  const tp::vector<DomainLinkData>& list, const tp::string& seg) {
    _guard;
    const DomainLinkData* link = nullptr;

    // it's binary_search
    DomainLinkData cmp(seg);
    auto it = std::lower_bound(list.cbegin(), list.cend(), cmp,
      [](const DomainLinkData& a, const DomainLinkData& b) { return a.suffix < b.suffix; });

    if (it != list.cend() && !(seg < it->suffix)) {
        link = &(*it);
    }

    return link;
    _unguard;
}

void DomainMatcher::parse_line(const tp::string& line) {
    _guard;
    if (line.empty()) {
        return;
    }

    tp::string seg;
    DomainLinkData* link = nullptr;

    for (int r = (int)line.length() - 1; r >= 0; r--) {
        if (line[r] == '.') {
            link = insert_domain_seg(link == nullptr ? domains : link->prefix, seg);
            seg.clear();
            continue;
        }

        seg.insert(seg.begin(), line[r]);
    }

    if (!seg.empty()) {
        insert_domain_seg(link == nullptr ? domains : link->prefix, seg);
    }
    _unguard;
}

bool DomainMatcher::load_from_stream(std::istream& is, size_t& loaded_count) {
    _guard;
    loaded_count = 0;
    if (!is) {
        return false;
    }

    const size_t max_domain_length = 256;
    is >> std::noskipws;

    tp::string line;
    line.reserve(max_domain_length);
    char a;
    while (is >> a) {
        if (a == '\n') {
            if (!line.empty()) {
                loaded_count++;
                parse_line(line);
                line.clear();
            }
        }

        if ((a >= 'a' && a <= 'z') || (a >= 'A' && a <= 'Z') || (a >= '0' && a <= '9') || a == '-' || a == '.') {
            line += a;
        }
    }

    if (!line.empty()) {
        loaded_count++;
        parse_line(line);
    }

    std::sort(domains.begin(), domains.end());
    for (auto& d : domains) {
        std::sort(d.prefix.begin(), d.prefix.end());
    }

    return true;
    _unguard;
}
bool DomainMatcher::load_from_file(const tp::string& filename, size_t& loaded_count) {
    _guard;
    tp::ifstream f(filename.c_str());
    return load_from_stream(f, loaded_count);
    _unguard;
}

bool DomainMatcher::is_match(const tp::string& domain) const {
    _guard;

    if (domain.empty()) {
        return false;
    }

    tp::string seg;
    const DomainLinkData* link = nullptr;

    size_t domain_level = 1;
    for (int r = (int)domain.length() - 1; r >= 0; r--) {
        if (domain[r] == '.') {
            bool is_top = link == nullptr ? true : link->is_top;
            link        = find_domain_seg(link == nullptr ? domains : link->prefix, seg);

            if (link == nullptr) {
                if (is_top) {
                    // xxx.com.cn
                    //     ^
                    return false;
                } else {
                    return domain_level > 2;
                }
            }

            domain_level++;
            seg.clear();
            continue;
        }

        seg.insert(seg.begin(), domain[r]);
    }

    if (domain_level == 1) {
        link = find_domain_seg(domains, domain);
        if (link != nullptr) {
            return link->prefix.empty();
        }
        return false;
    }

    if (link->prefix.empty()) {
        return true;
    }

    link = find_domain_seg(link->prefix, seg);
    return link != nullptr && link->prefix.empty();
    _unguard;
}

void DomainMatcher::test_cases() {

    tp::string gfw_list("singledomain-in-gfw\n \
		google.com\n \
		facebook.com\n \
		twitter.com\n \
		api.others.com\n \
		some.com.cn\n \
		");

    tp::istringstream is(gfw_list);

    size_t count = 0;
    DomainMatcher matcher;
    matcher.load_from_stream(is, count);

    _test_case_assert(count, 6);

    _test_case_assert(matcher.is_match("com"), false);
    _test_case_assert(matcher.is_match("singledomain"), false);
    _test_case_assert(matcher.is_match("singledomain-in-gfw"), true);
    _test_case_assert(matcher.is_match("www.baidu.com"), false);
    _test_case_assert(matcher.is_match("aa.www.baidu.com"), false);
    _test_case_assert(matcher.is_match("android.clients.google.com"), true);
    _test_case_assert(matcher.is_match("facebook.com"), true);
    _test_case_assert(matcher.is_match("api.facebook.com"), true);
    _test_case_assert(matcher.is_match("route.api.facebook.com"), true);
    _test_case_assert(matcher.is_match("www.jd.com"), false);
    _test_case_assert(matcher.is_match("jd.com"), false);
    _test_case_assert(matcher.is_match("h5.china.com.cn"), false);
    _test_case_assert(matcher.is_match("h5.some.com.cn"), true);
    _test_case_assert(matcher.is_match("some.com.cn"), true);

    _test_case_assert(matcher.is_match("others.com"), false);
    _test_case_assert(matcher.is_match("www.others.com"), false);
    _test_case_assert(matcher.is_match("api.others.com"), true);
    _test_case_assert(matcher.is_match("www.api.others.com"), true);
}
// clang-format off
static const uint32_t mask_values[] = {
  0,
  0x80000000, 0xC0000000, 0xE0000000, 0xF0000000,
  0xF8000000, 0xFC000000, 0xFE000000, 0xFF000000,
  0xFF800000, 0xFFC00000, 0xFFE00000, 0xFFF00000,
  0xFFF80000, 0xFFFC0000, 0xFFFE0000, 0xFFFF0000,
  0xFFFF8000, 0xFFFFC000, 0xFFFFE000, 0xFFFFF000,
  0xFFFFF800, 0xFFFFFC00, 0xFFFFFE00, 0xFFFFFF00,
  0xFFFFFF80, 0xFFFFFFC0, 0xFFFFFFE0, 0xFFFFFFF0,
  0xFFFFFFF8, 0xFFFFFFFC, 0xFFFFFFFE, 0xFFFFFFFF,
};
// clang-format on

uint32_t IPv4Matcher::get_ip_value(const tp::string& ip_str) {
    _guard;
    boost::system::error_code ec;
    auto addr = boost::asio::ip::make_address_v4(ip_str.c_str(), ec);
    if (ec) {
        return 0;
    }
    return addr.to_uint();
    _unguard;
}

static void filterIPLine(tp::string& line) {
    size_t j = 0;
    
    for (size_t i = 0; i < line.length(); ++i) {
        char c = line[i];
        if ((c >= '0' && c <= '9') || c == '.' || c == '/') {
            line[j++] = c;
        }
    }
    line.resize(j);
}

bool IPv4Matcher::load_from_stream(std::istream& is, const tp::string& filename, size_t& loaded_count) {
    _guard;
    loaded_count = 0;
    if (!is) {
        return false;
    }

    for (tp::string line; std::getline(is, line);) {
        filterIPLine(line);
        if (line.empty()) {
            continue;
        }
        auto pos = line.find('/');
        if (pos != std::string::npos) {
            tp::string ip_str = line.substr(0, pos);
            tp::string mask_str = line.substr(pos + 1);
            uint32_t ip = get_ip_value(ip_str);
            if (ip == 0) {
                tp::string error_msg = tp::string("[tun] error load '") + filename + tp::string("' invalid ip: ") + line;
                _log_with_date_time(error_msg, Log::ERROR);
                continue;
            }
            int mask = std::atoi(mask_str.c_str());
            if (mask < 0 || mask > 32) {
                tp::string error_msg = tp::string("[tun] error load '") + filename + tp::string("' invalid mask: ") + line;
                _log_with_date_time(error_msg, Log::ERROR);
                continue;
            }
            uint32_t subnet_mask = gsl::at(mask_values, mask);
            subnet[mask].emplace_back(ip & subnet_mask);
            loaded_count++;
        } else {
            uint32_t ip = get_ip_value(line);
            if (ip != 0) {
                ips.emplace_back(ip);
                loaded_count++;
            }
        }
    }
    for (auto& it : subnet) {
        std::sort(it.second.begin(), it.second.end());
    }
    std::sort(ips.begin(), ips.end());
    return true;
    _unguard;
}

bool IPv4Matcher::load_from_file(const tp::string& filename, size_t& loaded_count) {
    _guard;
    tp::ifstream ifs(filename.c_str());
    return load_from_stream(ifs, filename, loaded_count);
    _unguard;
}

bool IPv4Matcher::is_match(uint32_t ip) const {
    _guard;
    if (!ips.empty() && std::binary_search(ips.cbegin(), ips.cend(), ip)) {
        return true;
    }

    for (const auto& sub : subnet) {
        uint32_t net = ip & gsl::at(mask_values, sub.first);
        if (std::binary_search(sub.second.cbegin(), sub.second.cend(), net)) {
            return true;
        }
    }

    return false;
    _unguard;
}

void IPv4Matcher::test_cases() {

    size_t load_count = 0;
    IPv4Matcher matcher;
    matcher.load_from_file("china_mainland_ips.txt", load_count);

    _test_case_assert(matcher.is_match(get_ip_value("172.217.5.68")), false);
    _test_case_assert(matcher.is_match(get_ip_value("104.244.42.65")), false);
    _test_case_assert(matcher.is_match(get_ip_value("31.13.70.36")), false);

    _test_case_assert(matcher.is_match(get_ip_value("180.101.49.11")), true);
    _test_case_assert(matcher.is_match(get_ip_value("101.227.95.3")), true);
    _test_case_assert(matcher.is_match(get_ip_value("180.153.93.117")), true);
    _test_case_assert(matcher.is_match(get_ip_value("180.163.198.33")), true);
}

bool IPv6Matcher::load_from_stream(std::istream& is, const tp::string& filename, size_t& loaded_count) {
    _guard;
    loaded_count = 0;
    ranges.clear();
    if (!is) {
        return false;
    }
    size_t line_number = 0;
    for (tp::string line; std::getline(is, line);) {
        ++line_number;
        const auto comment = line.find('#');
        if (comment != tp::string::npos) {
            line.erase(comment);
        }
        const auto first = line.find_first_not_of(" \t\r\n");
        if (first == tp::string::npos) {
            continue;
        }
        line = line.substr(first, line.find_last_not_of(" \t\r\n") - first + 1);
        const auto slash = line.find('/');
        const auto host = line.substr(0, slash);
        unsigned prefix = 128;
        bool valid = host.find('%') == tp::string::npos;
        if (slash != tp::string::npos) {
            const auto mask = line.substr(slash + 1);
            valid = valid && !mask.empty();
            prefix = 0;
            for (char c : mask) {
                if (c < '0' || c > '9' || prefix > 128) {
                    valid = false;
                    break;
                }
                prefix = prefix * 10 + static_cast<unsigned>(c - '0');
            }
            valid = valid && prefix <= 128;
        }
        boost::system::error_code ec;
        const auto address = boost::asio::ip::make_address_v6(host.c_str(), ec);
        if (!valid || ec) {
            _log_with_date_time("[route] invalid IPv6 entry in " + filename + ":" + tp::to_string(line_number) +
                                  ": " + line, Log::WARN);
            continue;
        }
        Range range{address.to_bytes(), address.to_bytes()};
        for (unsigned i = 0; i < 16; ++i) {
            const unsigned bits = prefix >= 8 ? 8 : prefix;
            const auto mask = static_cast<unsigned char>(0xffu << (8 - bits));
            range.first[i] &= mask;
            range.last[i] |= static_cast<unsigned char>(~mask);
            prefix -= bits;
        }
        ranges.push_back(range);
        ++loaded_count;
    }
    std::sort(ranges.begin(), ranges.end(), [](const Range& a, const Range& b) { return a.first < b.first; });
    size_t merged = 0;
    for (const auto& range : ranges) {
        bool overlaps = false;
        if (merged != 0) {
            auto next = ranges[merged - 1].last;
            // Saturating successor also merges adjacent CIDR ranges.
            for (size_t i = next.size(); i > 0; --i) {
                if (++next[i - 1] != 0) {
                    break;
                }
                if (i == 1) {
                    next.fill(0xff);
                }
            }
            overlaps = range.first <= next;
        }
        if (overlaps) {
            ranges[merged - 1].last = std::max(ranges[merged - 1].last, range.last);
        } else {
            ranges[merged++] = range;
        }
    }
    ranges.resize(merged);
    return !is.bad();
    _unguard;
}

bool IPv6Matcher::load_from_file(const tp::string& filename, size_t& loaded_count) {
    _guard;
    tp::ifstream stream(filename.c_str());
    return load_from_stream(stream, filename, loaded_count);
    _unguard;
}

bool IPv6Matcher::is_match(const boost::asio::ip::address_v6& ip) const {
    _guard;
    const auto bytes = ip.to_bytes();
    auto it = std::upper_bound(ranges.begin(), ranges.end(), bytes,
      [](const Address& address, const Range& range) { return address < range.first; });
    return it != ranges.begin() && bytes <= (--it)->last;
    _unguard;
}

bool IPMatcher::load_from_stream(
  std::istream& is, const tp::string& filename, size_t& ipv4_count, size_t& ipv6_count) {
    _guard;
    ipv4 = IPv4Matcher{};
    ipv6 = IPv6Matcher{};
    ipv4_count = ipv6_count = ipv6_entries = 0;
    if (!is) {
        return false;
    }
    tp::stringstream v4_lines;
    tp::stringstream v6_lines;
    for (tp::string line; std::getline(is, line);) {
        const auto comment = line.find('#');
        const auto colon = line.find(':');
        if (colon != tp::string::npos && (comment == tp::string::npos || colon < comment)) {
            v6_lines << line;
        } else {
            v4_lines << line;
        }
        v4_lines << '\n';
        v6_lines << '\n'; // Keep original line numbers in IPv6 diagnostics.
    }
    const bool v4_ok = ipv4.load_from_stream(v4_lines, filename, ipv4_count);
    const bool v6_ok = ipv6.load_from_stream(v6_lines, filename, ipv6_count);
    ipv6_entries = ipv6_count;
    return !is.bad() && v4_ok && v6_ok;
    _unguard;
}

bool IPMatcher::load_from_file(const tp::string& filename, size_t& ipv4_count, size_t& ipv6_count) {
    _guard;
    tp::ifstream stream(filename.c_str());
    return load_from_stream(stream, filename, ipv4_count, ipv6_count);
    _unguard;
}

bool IPMatcher::is_match(const boost::asio::ip::address& ip) const {
    _guard;
    if (ip.is_v4()) {
        return ipv4.is_match(ip.to_v4().to_uint());
    }
    const auto v6 = ip.to_v6();
    if (v6.is_v4_mapped()) {
        return ipv4.is_match(boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, v6).to_uint());
    }
    return ipv6.is_match(v6);
    _unguard;
}

bool set_udp_send_recv_buf(int fd, int buf_size) {
    _guard;
    if (buf_size > 0) {

        int size = buf_size;
        if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF,
#ifndef _WIN32
              &size,
#else
              (const char*)&size,
#endif
              sizeof(size)) != 0) {
            _log_with_date_time("[udp] setsockopt SO_RCVBUF failed!", Log::ERROR);
            return false;
        }

        size = buf_size;
        if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF,
#ifndef _WIN32
              &size,
#else
              (const char*)&size,
#endif
              sizeof(size)) != 0) {
            _log_with_date_time("[udp] setsockopt SO_SNDBUF failed!", Log::ERROR);
            return false;
        }
    }

    return true;
    _unguard;
}

udp::endpoint make_udp_endpoint_safe(const tp::string& address, uint16_t port, boost::system::error_code& ec) {
    _guard;
    auto endpoint =
      udp::endpoint(make_address((address == "0" || address.length() == 0) ? "127.0.0.1" : address.c_str(), ec), port);
    if (ec) {
        return udp::endpoint();
    }
    return endpoint;

    _unguard;
}

FILE_LOCK_HANDLE get_file_lock(const char* filename) {
    _guard;

#ifndef _WIN32
    int lock = open(filename, O_WRONLY | O_CREAT | O_APPEND, S_IRUSR | S_IWUSR);
    if (lock == 0) {
        return -1;
    }

    if (flock(lock, LOCK_EX | LOCK_NB) != 0) {
        close(lock);
        return -1;
    }

    return lock;
#else
    auto hFile = CreateFileA(filename, // name of the write
      GENERIC_WRITE,                   // open for writing
      0,                               // do not share
      NULL,                            // default security
      CREATE_ALWAYS,                   // create new file only
      FILE_ATTRIBUTE_NORMAL,           // normal file
      NULL);                           // no attr. template

    if (hFile == INVALID_LOCK_HANDLE) {
        _log_with_date_time(
          "CreateFileA " + tp::string(filename) + " failed, LastError : " + tp::to_string(::GetLastError()), Log::ERROR);
    }
    return hFile;
#endif

    _unguard;
}

void close_file_lock(FILE_LOCK_HANDLE& file_fd) {
    _guard;

    if (file_fd != INVALID_LOCK_HANDLE) {
#ifndef _WIN32
        close(file_fd);
#else
        CloseHandle(file_fd);
#endif
        file_fd = INVALID_LOCK_HANDLE;
    }

    _unguard;
}

bool is_quic_client_uni_stream(int64_t stream_id) {
    return (stream_id & 0x3) == 2;
}

bool is_quic_uni_stream(int64_t stream_id) {
    return (stream_id & 0x2) != 0;
}

tp::string dump_data_summary(const uint8_t* data, std::size_t len) {
    if (len == 0) {
        return "empty";
    }
    char buf[128];
    std::size_t prefix_len = std::min(len, std::size_t(16));
    std::size_t suffix_len = (len > 32) ? 16 : (len - prefix_len);
    
    tp::string prefix_str;
    for (std::size_t i = 0; i < prefix_len; ++i) {
        char c = static_cast<char>(data[i]);
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
            prefix_str.push_back(c);
        } else {
            prefix_str.push_back('.');
        }
    }
    
    tp::string suffix_str;
    if (suffix_len > 0) {
        for (std::size_t i = len - suffix_len; i < len; ++i) {
            char c = static_cast<char>(data[i]);
            if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
                suffix_str.push_back(c);
            } else {
                suffix_str.push_back('.');
            }
        }
    }
    
    snprintf(buf, sizeof(buf), "len=%zu prefix=%s suffix=%s", len, prefix_str.c_str(), suffix_str.c_str());
    return tp::string(buf);
}

#ifndef _WIN32 // nat mode does not support in windows platform

static bool cmsg_holds(const struct cmsghdr* cmsg, size_t payload_size) {
    return cmsg != nullptr && cmsg->cmsg_len >= CMSG_LEN(payload_size);
}

// IPv4-mapped IPv6 (::ffff:a.b.c.d) is returned as an IPv4 literal so callers
// encode ATYP 1 and bind an AF_INET reply socket. A non-zero scope id is kept
// by address_v6::to_string() (fe80::1%eth0) and stays ATYP 3.
static tp::pair<tp::string, uint16_t> endpoint_from_sockaddr(const struct sockaddr_storage& addr) {
    _guard;

    if (addr.ss_family == AF_INET) {
        const auto* sa = reinterpret_cast<const struct sockaddr_in*>(&addr);
        address_v4::bytes_type bytes{};
        std::memcpy(bytes.data(), &sa->sin_addr, bytes.size());
        return tp::make_pair(tp::string(make_address_v4(bytes).to_string().c_str()), ntohs(sa->sin_port));
    }
    if (addr.ss_family == AF_INET6) {
        const auto* sa = reinterpret_cast<const struct sockaddr_in6*>(&addr);
        address_v6::bytes_type bytes{};
        std::memcpy(bytes.data(), &sa->sin6_addr, bytes.size());
        const address_v6 v6(bytes, sa->sin6_scope_id);
        const uint16_t port = ntohs(sa->sin6_port);
        if (v6.is_v4_mapped()) {
            const auto mapped = make_address_v4(v4_mapped, v6);
            return tp::make_pair(tp::string(mapped.to_string().c_str()), port);
        }
        return tp::make_pair(tp::string(v6.to_string().c_str()), port);
    }
    return tp::make_pair(tp::string(""), static_cast<uint16_t>(0));

    _unguard;
}

static bool sockaddr_is_v4_mapped(const struct sockaddr_storage& addr) {
    if (addr.ss_family != AF_INET6) {
        return false;
    }
    const auto* sa = reinterpret_cast<const struct sockaddr_in6*>(&addr);
    address_v6::bytes_type bytes{};
    std::memcpy(bytes.data(), &sa->sin6_addr, bytes.size());
    return address_v6(bytes).is_v4_mapped();
}

// Copied from shadowsocks-libev udprelay.c and extended for dual-stack.
// An IPv4 datagram on an AF_INET6 socket carries SOL_IP/IP_RECVORIGDSTADDR.
// An IPv6 datagram carries SOL_IPV6/IPV6_RECVORIGDSTADDR. Prefer the cmsg
// that matches the source family so a dual-stack listener does not unwrap
// the wrong one when both are present.
static int get_dstaddr(
  struct msghdr* msg, struct sockaddr_storage* dstaddr, const struct sockaddr_storage* src) {
    _guard;

    struct sockaddr_storage v4_dst {};
    struct sockaddr_storage v6_dst {};
    bool have_v4 = false;
    bool have_v6 = false;

    for (struct cmsghdr* cmsg = CMSG_FIRSTHDR(msg); cmsg; cmsg = CMSG_NXTHDR(msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_IP && cmsg->cmsg_type == IP_RECVORIGDSTADDR &&
            cmsg_holds(cmsg, sizeof(struct sockaddr_in))) {
            std::memcpy(&v4_dst, CMSG_DATA(cmsg), sizeof(struct sockaddr_in));
            v4_dst.ss_family = AF_INET;
            have_v4          = true;
        } else if (cmsg->cmsg_level == SOL_IPV6 && cmsg->cmsg_type == IPV6_RECVORIGDSTADDR &&
                   cmsg_holds(cmsg, sizeof(struct sockaddr_in6))) {
            std::memcpy(&v6_dst, CMSG_DATA(cmsg), sizeof(struct sockaddr_in6));
            v6_dst.ss_family = AF_INET6;
            have_v6          = true;
        }
    }

    const bool src_is_ipv4 = src->ss_family == AF_INET || sockaddr_is_v4_mapped(*src);
    if (src_is_ipv4) {
        if (have_v4) {
            *dstaddr = v4_dst;
            return 0;
        }
        if (have_v6) {
            *dstaddr = v6_dst;
            return 0;
        }
    } else {
        if (have_v6) {
            *dstaddr = v6_dst;
            return 0;
        }
        if (have_v4) {
            *dstaddr = v4_dst;
            return 0;
        }
    }
    return 1;

    _unguard;
}

static int get_ttl(struct msghdr* msg) {
    _guard;

    struct cmsghdr* cmsg = nullptr;
    for (cmsg = CMSG_FIRSTHDR(msg); cmsg; cmsg = CMSG_NXTHDR(msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_IP && cmsg->cmsg_type == IP_TTL) {
            return *(int*)CMSG_DATA(cmsg);
        }

        if (cmsg->cmsg_level == SOL_IPV6 && cmsg->cmsg_type == IPV6_HOPLIMIT) {
            return *(int*)CMSG_DATA(cmsg);
        }
    }

    return -1;
    _unguard;
}

static int read_original_dst(
  int fd, int level, int optname, struct sockaddr_storage* dest, const char* name) {
    std::memset(dest, 0, sizeof(*dest));
    socklen_t socklen = sizeof(*dest);
    if (getsockopt(fd, level, optname, dest, &socklen) != 0) {
        const int err = errno;
        _log_with_date_time(tp::string("recv_target_endpoint getsockopt ") + name + " failed: " + std::strerror(err) +
                              " (errno=" + tp::to_string(err) + ")",
          Log::INFO);
        return -1;
    }
    return 0;
}

tp::pair<tp::string, uint16_t> recv_target_endpoint(int _fd, bool use_tproxy) {
    _guard;

#ifdef ENABLE_NAT
    // REDIRECT stores the pre-NAT destination in conntrack. IPv6 sockets need
    // SOL_IPV6/IP6T_SO_ORIGINAL_DST (both option numbers are 80; the level
    // differs). SOL_IP/SO_ORIGINAL_DST returns -1 (ENOENT) on a real IPv6
    // socket. An IPv4 connection accepted on a dual-stack socket has a
    // v4-mapped local address and the original destination is in the IPv4
    // conntrack, so SO_ORIGINAL_DST is tried first in that case.
    // TPROXY publishes the same address via getsockname on the accepted socket.
    struct sockaddr_storage destaddr {};
    int error = 0;
    if (use_tproxy) {
        socklen_t socklen = sizeof(destaddr);
        error             = getsockname(_fd, reinterpret_cast<struct sockaddr*>(&destaddr), &socklen);
        if (error != 0) {
            const int err = errno;
            _log_with_date_time(tp::string("recv_target_endpoint getsockname failed: ") + std::strerror(err) +
                                  " (errno=" + tp::to_string(err) + ")",
              Log::INFO);
        }
    } else {
        struct sockaddr_storage local {};
        socklen_t local_len = sizeof(local);
        bool prefer_ipv6    = false;
        if (getsockname(_fd, reinterpret_cast<struct sockaddr*>(&local), &local_len) == 0) {
            prefer_ipv6 = local.ss_family == AF_INET6 && !sockaddr_is_v4_mapped(local);
        }
        if (prefer_ipv6) {
            error = read_original_dst(_fd, SOL_IPV6, IP6T_SO_ORIGINAL_DST, &destaddr, "IP6T_SO_ORIGINAL_DST");
            if (error) {
                error = read_original_dst(_fd, SOL_IP, SO_ORIGINAL_DST, &destaddr, "SO_ORIGINAL_DST");
            }
        } else {
            error = read_original_dst(_fd, SOL_IP, SO_ORIGINAL_DST, &destaddr, "SO_ORIGINAL_DST");
            if (error) {
                error = read_original_dst(_fd, SOL_IPV6, IP6T_SO_ORIGINAL_DST, &destaddr, "IP6T_SO_ORIGINAL_DST");
            }
        }
    }

    if (error) {
        return tp::make_pair(tp::string(""), static_cast<uint16_t>(0));
    }

    const auto endpoint = endpoint_from_sockaddr(destaddr);
    if (endpoint.first.empty() || endpoint.second == 0) {
        _log_with_date_time("recv_target_endpoint original destination is empty", Log::INFO);
        return tp::make_pair(tp::string(""), static_cast<uint16_t>(0));
    }
    _log_with_date_time(
      tp::string("recv_target_endpoint original destination ") + format_host_port(endpoint.first, endpoint.second),
      Log::INFO);
    return endpoint;
#else  // ENABLE_NAT
    return tp::make_pair(use_tproxy ? tp::string("") : tp::string("0"), (uint16_t)_fd);
#endif // ENABLE_NAT

    _unguard;
}

// copied from shadowsocks-libev udprelay.c
// it works if in NAT mode
tp::pair<tp::string, uint16_t> recv_tproxy_udp_msg(
  int fd, boost::asio::ip::udp::endpoint& target_endpoint, char* buf, int& buf_len, int& ttl) {
    _guard;

    // 64 bytes fits an IPv4 origdst plus a TTL cmsg, and one IPv6 origdst, but
    // not IPV6_ORIGDSTADDR together with IPV6_HOPLIMIT or both address families.
    // CMSG_SPACE(sockaddr_in6) + CMSG_SPACE(sockaddr_in) + CMSG_SPACE(int) is
    // about 104 bytes on 64-bit Linux; 256 leaves room for alignment.
    char control_buffer[256];
    std::memset(control_buffer, 0, sizeof(control_buffer));
    struct sockaddr_storage src_addr {};
    struct msghdr msg {};
    struct iovec iov[1]{};
    struct sockaddr_storage dst_addr {};

    msg.msg_name    = &src_addr;
    msg.msg_namelen = sizeof(struct sockaddr_storage);

    msg.msg_control    = control_buffer;
    msg.msg_controllen = sizeof(control_buffer);

    const int packet_size = DEFAULT_PACKET_SIZE;
    const int buf_size    = DEFAULT_PACKET_SIZE * 2;

    iov[0].iov_base = buf;
    iov[0].iov_len  = buf_size;
    msg.msg_iov     = iov;
    msg.msg_iovlen  = 1;

    buf_len = recvmsg(fd, &msg, 0);
    if (buf_len == -1) {
        _log_with_date_time(tp::string("[udp] server_recvmsg failed: ") + std::strerror(errno), Log::FATAL);
    } else {
        if ((msg.msg_flags & MSG_CTRUNC) != 0) {
            _log_with_date_time(
              "[udp] recvmsg control buffer truncated; original destination may be missing", Log::WARN);
        }
        if (buf_len > packet_size) {
            _log_with_date_time(tp::string("[udp] UDP server_recv_recvmsg fragmentation, MTU at least be: ") +
                                  tp::to_string(buf_len + PACKET_HEADER_SIZE),
              Log::INFO);
        }

        ttl = get_ttl(&msg);
        if (get_dstaddr(&msg, &dst_addr, &src_addr) != 0) {
            _log_with_date_time("[udp] unable to get dest addr!", Log::FATAL);
        } else {
            const auto target_dst = endpoint_from_sockaddr(dst_addr);
            const auto src_dst    = endpoint_from_sockaddr(src_addr);
            if (target_dst.first.empty() || target_dst.second == 0 || src_dst.first.empty()) {
                _log_with_date_time("[udp] original destination or source address is empty", Log::FATAL);
                return tp::make_pair(tp::string(""), static_cast<uint16_t>(0));
            }
            boost::system::error_code ec;
            const auto source = boost::asio::ip::make_address(src_dst.first.c_str(), ec);
            if (ec) {
                _log_with_date_time(tp::string("[udp] cannot parse source address ") + src_dst.first, Log::FATAL);
                return tp::make_pair(tp::string(""), static_cast<uint16_t>(0));
            }
            target_endpoint.address(source);
            target_endpoint.port(src_dst.second);
            _log_with_date_time(tp::string("[udp] original destination ") +
                                  format_host_port(target_dst.first, target_dst.second),
              Log::INFO);
            return target_dst;
        }
    }

    return tp::make_pair(tp::string(""), static_cast<uint16_t>(0));

    _unguard;
}

static bool setsockopt_int_logged(int fd, int level, int optname, const char* name, Log::Level level_on_fail) {
    const int opt = 1;
    if (setsockopt(fd, level, optname, &opt, sizeof(opt)) != 0) {
        const int err = errno;
        _log_with_date_time(tp::string("setsockopt fd [") + tp::to_string(fd) + "] " + name + " failed: " +
                              std::strerror(err) + " (errno=" + tp::to_string(err) + ")",
          level_on_fail);
        return false;
    }
    return true;
}

bool prepare_transparent_socket(int fd, bool is_ipv4) {
    // IPv4: SOL_IP / IP_TRANSPARENT (19). IPv6: SOL_IPV6 / IPV6_TRANSPARENT (75).
    if (is_ipv4) {
        return setsockopt_int_logged(fd, SOL_IP, IP_TRANSPARENT, "IP_TRANSPARENT", Log::FATAL);
    }
    return setsockopt_int_logged(fd, SOL_IPV6, IPV6_TRANSPARENT, "IPV6_TRANSPARENT", Log::FATAL);
}

bool prepare_nat_udp_bind(int fd, bool is_ipv4, bool recv_ttl) {
    _guard;

    const int opt = 1;
    if (!prepare_transparent_socket(fd, is_ipv4)) {
        _log_with_date_time("[udp] setsockopt transparent failed!", Log::FATAL);
        return false;
    }

    if (is_ipv4) {
        if (!setsockopt_int_logged(fd, SOL_IP, IP_RECVORIGDSTADDR, "IP_RECVORIGDSTADDR", Log::FATAL)) {
            return false;
        }
        if (recv_ttl) {
            // Hop limit / TTL is diagnostic only. Keep going if the kernel rejects it.
            setsockopt_int_logged(fd, SOL_IP, IP_RECVTTL, "IP_RECVTTL", Log::ERROR);
        }
    } else {
        if (!setsockopt_int_logged(fd, SOL_IPV6, IPV6_RECVORIGDSTADDR, "IPV6_RECVORIGDSTADDR", Log::FATAL)) {
            return false;
        }
        if (recv_ttl) {
            setsockopt_int_logged(fd, SOL_IPV6, IPV6_RECVHOPLIMIT, "IPV6_RECVHOPLIMIT", Log::ERROR);
        }

        // Dual-stack (IPV6_V6ONLY=0): IPv4 datagrams deliver a sockaddr_in in
        // SOL_IP/IP_RECVORIGDSTADDR, not the IPv6 cmsg. A v6-only socket may
        // reject the IPv4 options; IPv6 reception still stands.
        int v6only          = 0;
        socklen_t v6only_len = sizeof(v6only);
        const bool known    = getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, &v6only_len) == 0;
        if (!known || v6only == 0) {
            setsockopt_int_logged(fd, SOL_IP, IP_TRANSPARENT, "IP_TRANSPARENT", Log::WARN);
            setsockopt_int_logged(fd, SOL_IP, IP_RECVORIGDSTADDR, "IP_RECVORIGDSTADDR", Log::WARN);
            if (recv_ttl) {
                setsockopt_int_logged(fd, SOL_IP, IP_RECVTTL, "IP_RECVTTL", Log::WARN);
            }
        }
    }

    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) != 0) {
        _log_with_date_time("[udp] setsockopt SO_REUSEADDR failed!", Log::FATAL);
        return false;
    }

    return true;
    _unguard;
}

bool prepare_nat_udp_target_bind(
  int fd, bool is_ipv4, const boost::asio::ip::udp::endpoint& udp_target_endpoint, int buf_size) {
    _guard;
    const int opt = 1;
    if (!prepare_transparent_socket(fd, is_ipv4)) {
        _log_with_endpoint(udp_target_endpoint, "[udp] setsockopt transparent failed!", Log::FATAL);
        return false;
    }

    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) != 0) {
        _log_with_endpoint(udp_target_endpoint, "[udp] setsockopt SO_REUSEADDR failed!", Log::FATAL);
        return false;
    }

    if (buf_size > 0) {
        set_udp_send_recv_buf(fd, buf_size);
    }

    return true;
    _unguard;
}

#else

tp::pair<tp::string, uint16_t> recv_target_endpoint(int _native_fd, bool use_tproxy) {
    throw std::runtime_error(tp::string("NAT is not supported in Windows").c_str());
}

tp::pair<tp::string, uint16_t> recv_tproxy_udp_msg(
  int fd, boost::asio::ip::udp::endpoint& target_endpoint, char* buf, int& buf_len, int& ttl) {
    throw std::runtime_error(tp::string("NAT is not supported in Windows").c_str());
}

bool prepare_transparent_socket(int fd, bool is_ipv4) { throw std::runtime_error(tp::string("NAT is not supported in Windows").c_str()); }

bool prepare_nat_udp_bind(int fd, bool is_ipv4, bool recv_ttl) {
    throw std::runtime_error(tp::string("NAT is not supported in Windows").c_str());
}

bool prepare_nat_udp_target_bind(
  int fd, bool is_ipv4, const boost::asio::ip::udp::endpoint& udp_target_endpoint, int buf_size) {
    throw std::runtime_error(tp::string("NAT is not supported in Windows").c_str());
}

#endif // _WIN32