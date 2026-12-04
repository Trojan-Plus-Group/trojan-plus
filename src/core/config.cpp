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

#include "config.h"
#include "ssl/boringssl_compat.h"
#include "ssl/chrome_profile.h"
#include <boost/property_tree/json_parser.hpp>
#include <cerrno>
#include <cstdlib>
#include <gsl/gsl>
#include <openssl/evp.h>
#include <sstream>
#include <stdexcept>

#ifdef _WIN32
#include <tchar.h>
#include <wincrypt.h>
#endif // _WIN32
#ifdef __APPLE__
#include <Security/Security.h>
#endif // __APPLE__
#include "mem/memallocator.h"
#include "core/icmpd.h"
#include "core/utils.h"
#include "session/session.h"
#include "ssl/ssldefaults.h"

using namespace boost::property_tree;
using namespace boost::asio::ssl;

const static int default_udp_timeout            = 60;
const static int default_udp_forward_socket_buf = 65536 * 20;
const static int default_udp_socket_buf         = -1; // -1 means don't setsocketopt
const static int default_udp_recv_buf           = 8192;

const static int default_log_level = int(Log::INFO);

const static long default_ssl_session_timeout   = 600;
const static int default_ssl_shutdown_wait_time = 30;

const static int default_tcp_fast_open_qlen   = 20;
const static int default_tcp_connect_time_out = 10;

const static uint32_t default_experimental_pipeline_num        = 0;
const static uint32_t default_experimental_pipeline_timeout    = 600;
const static uint32_t default_experimental_pipeline_ack_window = 200;

const static uint16_t default_tun_mtu = 1500;
const static int default_tun_fd       = -1;

const static uint16_t default_dns_port      = 53;
const static int default_dns_udp_timeout    = 5;
const static int default_dns_udp_recv_buf   = 512 * 4;
const static int default_dns_udp_socket_buf = -1;

void Config::load(const tp::string& filename) {
    _guard;
    ptree tree;
    read_json(filename.c_str(), tree);
    populate(tree);

    // fix relative paths
    size_t pos = filename.find_last_of("\\/");
    if (pos != tp::string::npos) {
        tp::string prefix = filename.substr(0, pos + 1);
        if (!ssl.cert.empty() && ssl.cert.find_first_of("\\/") == tp::string::npos) {
            ssl.cert = prefix + ssl.cert;
        }
        if (!ssl.key.empty() && ssl.key.find_first_of("\\/") == tp::string::npos) {
            ssl.key = prefix + ssl.key;
        }
    }

    _unguard;
}

void Config::populate(const tp::string& JSON) {
    _guard;
    tp::istringstream s(JSON);
    ptree tree;
    read_json(s, tree);
    populate(tree);
    _unguard;
}

void Config::populate(const ptree& tree) {
    _guard;
    // read the log_level first
    log_level = static_cast<Log::Level>(tree.get("log_level", default_log_level));
    log_live_counters = tree.get("log_live_counters", false);
    if (Log::level == Log::INVALID) {
        // don't let load-balance config override the log level
        Log::level = log_level;
    }

    tp::string rt = tree.get("run_type", std::string("client")).c_str();
    if (rt == "server") {
        run_type = SERVER;
    } else if (rt == "forward") {
        run_type = FORWARD;
    } else if (rt == "nat") {
        run_type = NAT;
    } else if (rt == "client") {
        run_type = CLIENT;
    } else if (rt == "client_tun") {
        run_type = CLIENT_TUN;
    } else {
        throw std::runtime_error(tp::string("wrong run_type in config file").c_str());
    }
    bool is_server = run_type == SERVER;

    local_addr  = tree.get("local_addr", std::string()).c_str();
    local_port  = tree.get("local_port", uint16_t());
    remote_addr = tree.get("remote_addr", std::string()).c_str();
    remote_port = tree.get("remote_port", uint16_t());
    target_addr = tree.get("target_addr", std::string()).c_str();
    target_port = tree.get("target_port", uint16_t());
    tp::map<tp::string, tp::string>().swap(password);
    if (tree.get_child_optional("password")) {
        for (const auto& item : tree.get_child("password")) {
            const auto& p       = item.second.get_value<std::string>();
            password[SHA224(p.c_str())] = p.c_str();
        }
    }

    udp_timeout            = tree.get("udp_timeout", default_udp_timeout);
    udp_socket_buf         = tree.get("udp_socket_buf", default_udp_socket_buf);
    udp_forward_socket_buf = tree.get("udp_forward_socket_buf", default_udp_forward_socket_buf);
    udp_recv_buf           = tree.get("udp_recv_buf", default_udp_recv_buf);

    ssl.verify               = tree.get("ssl.verify", true);
    ssl.verify_hostname      = tree.get("ssl.verify_hostname", true);
    ssl.cert                 = tree.get("ssl.cert", std::string()).c_str();
    ssl.key                  = tree.get("ssl.key", std::string()).c_str();
    ssl.key_password         = tree.get("ssl.key_password", std::string()).c_str();
    ssl.padding = tree.get("ssl.padding", true);
    const auto padding_bytes = tree.get<int64_t>("ssl.padding_bytes", 16384);
    if (padding_bytes < 0 || padding_bytes > UINT32_MAX) {
        throw std::invalid_argument("ssl.padding_bytes must be between 0 and 4294967295");
    }
    ssl.padding_bytes = static_cast<uint32_t>(padding_bytes);
    const auto padding_flushes = tree.get<int64_t>("ssl.padding_flushes", 8);
    if (padding_flushes < 0 || padding_flushes > UINT32_MAX) {
        throw std::invalid_argument("ssl.padding_flushes must be between 0 and 4294967295");
    }
    ssl.padding_flushes = static_cast<uint32_t>(padding_flushes);
    ssl.fingerprint = tree.get("ssl.fingerprint", std::string("chrome")).c_str();
    if (ssl.fingerprint != "chrome" && ssl.fingerprint != "none") {
        throw std::runtime_error("ssl.fingerprint must be chrome or none");
    }
    ssl.cipher               = tree.get("ssl.cipher", std::string()).c_str();
    ssl.cipher_tls13         = tree.get("ssl.cipher_tls13", std::string()).c_str();
    ssl.prefer_server_cipher = tree.get("ssl.prefer_server_cipher", true);
    ssl.sni                  = tree.get("ssl.sni", std::string()).c_str();
    ssl.alpn                 = tp::string();
    if (tree.get_child_optional("ssl.alpn")) {
        for (const auto& item : tree.get_child("ssl.alpn")) {
            const auto& proto = item.second.get_value<std::string>();
            ssl.alpn += (char)((unsigned char)(proto.length()));
            ssl.alpn += proto.c_str();
        }
    }
    tp::map<tp::string, uint16_t>().swap(ssl.alpn_port_override);
    if (tree.get_child_optional("ssl.alpn_port_override")) {
        for (const auto& item : tree.get_child("ssl.alpn_port_override")) {
            ssl.alpn_port_override[item.first.c_str()] = item.second.get_value<uint16_t>();
        }
    }
    ssl.reuse_session          = tree.get("ssl.reuse_session", true);
    ssl.session_ticket         = tree.get("ssl.session_ticket", false);
    ssl.session_timeout        = tree.get("ssl.session_timeout", default_ssl_session_timeout);
    ssl.ssl_shutdown_wait_time = tree.get("ssl.ssl_shutdown_wait_time", default_ssl_shutdown_wait_time);
    ssl.plain_http_response    = tree.get("ssl.plain_http_response", std::string()).c_str();
    ssl.plain_http_server      = tree.get("ssl.plain_http_server", std::string("nginx")).c_str();
    const auto handshake_timeout = tree.get<int64_t>("ssl.handshake_timeout", 60);
    if (handshake_timeout < 0 || handshake_timeout > UINT32_MAX) {
        throw std::invalid_argument("ssl.handshake_timeout must be between 0 and 4294967295 seconds");
    }
    ssl.handshake_timeout = static_cast<uint32_t>(handshake_timeout);
    for (unsigned char c : ssl.plain_http_server) {
        if (c < 32 || c == 127) {
            throw std::invalid_argument("ssl.plain_http_server must not contain control characters");
        }
    }
    ssl.curves                 = tree.get("ssl.curves", std::string()).c_str();
    if (!is_server && (!ssl.cipher.empty() || !ssl.cipher_tls13.empty() || !ssl.curves.empty())) {
        _log_with_date_time("Nonempty ssl.cipher, ssl.cipher_tls13 or ssl.curves overrides TLS defaults; fingerprint differs",
                            Log::WARN);
    }
    if (!tree.get("ssl.dhparam", std::string()).empty()) {
        _log_with_date_time("ssl.dhparam is ignored: FFDHE is not supported", Log::WARN);
    }

    tcp.prefer_ipv4      = tree.get("tcp.prefer_ipv4", false);
    tcp.ipv6_only        = tree.get("tcp.ipv6_only", false);
    tcp.no_delay         = tree.get("tcp.no_delay", true);
    tcp.keep_alive       = tree.get("tcp.keep_alive", true);
    tcp.reuse_port       = tree.get("tcp.reuse_port", false);
    tcp.fast_open        = tree.get("tcp.fast_open", false);
    tcp.use_tproxy       = tree.get("tcp.use_tproxy", false);
    tcp.fast_open_qlen   = tree.get("tcp.fast_open_qlen", default_tcp_fast_open_qlen);
    tcp.connect_time_out = tree.get("tcp.connect_time_out", default_tcp_connect_time_out);

    experimental.pipeline_num = tree.get("experimental.pipeline_num", default_experimental_pipeline_num);
    experimental.pipeline_timeout = tree.get("experimental.pipeline_timeout", default_experimental_pipeline_timeout);
    experimental.pipeline_ack_window =
      tree.get("experimental.pipeline_ack_window", default_experimental_pipeline_ack_window);
    experimental.pipeline_loadbalance_configs.clear();
    experimental._pipeline_loadbalance_configs.clear();
    experimental._pipeline_loadbalance_context.clear();
    experimental.pipeline_proxy_icmp = tree.get("experimental.pipeline_proxy_icmp", false);
    if (run_type != SERVER) {
        if (tree.get_child_optional("experimental.pipeline_loadbalance_configs")) {
            for (const auto& item : tree.get_child("experimental.pipeline_loadbalance_configs")) {
                const auto& config = item.second.get_value<std::string>();
                experimental.pipeline_loadbalance_configs.emplace_back(config.c_str());
            }

            if (!experimental.pipeline_loadbalance_configs.empty()) {
                tp::string tmp;
                _log_with_date_time("Pipeline will use load balance config:", Log::WARN);
                for (const auto& item : experimental.pipeline_loadbalance_configs) {

                    auto other = TP_MAKE_SHARED(Config);
                    other->load(item);

                    auto ssl = TP_MAKE_SHARED(boost::asio::ssl::context, context::sslv23);
                    other->prepare_ssl_context(*ssl, tmp);

                    experimental._pipeline_loadbalance_configs.emplace_back(other);
                    experimental._pipeline_loadbalance_context.emplace_back(ssl);
                    _log_with_date_time("Loaded " + item + " config.", Log::WARN);
                }

                if (experimental.pipeline_num == 0) {
                    _log_with_date_time(
                      "Pipeline load balance need to enable pipeline (std::set pipeline_num as non zero)", Log::ERROR);
                }
            }
        }
    }

    quic.enabled                = tree.get("quic.enabled", false);
    quic.prefer_ipv6            = tree.get("quic.prefer_ipv6", true);
    quic.retry_connect_timeout_ms = tree.get("quic.retry_connect_timeout_ms", 1000U);
    quic.alpn_token             = tree.get("quic.alpn_token", std::string("h3")).c_str();
    quic.max_idle_timeout_ms    = tree.get("quic.max_idle_timeout_ms", 60000U);
    quic.max_concurrent_streams = tree.get("quic.max_concurrent_streams", is_server ? 1000U : 100U);
    quic.max_datagram_size      = tree.get("quic.max_datagram_size", 1200U);
    quic.tx_udp_payload_size    = 0;
    if (const auto raw = tree.get_optional<std::string>("quic.tx_udp_payload_size")) {
        // Parse by hand so garbage or huge values warn and fall back instead of aborting startup.
        const std::string text = *raw;
        char* end = nullptr;
        errno = 0;
        const unsigned long long value = std::strtoull(text.c_str(), &end, 10);
        const bool numeric = !text.empty() && text[0] != '-' && end && *end == '\0' && errno == 0;
        if (numeric && (value == 0 || (value >= 1200 && value <= 1452))) {
            quic.tx_udp_payload_size = static_cast<uint32_t>(value);
        } else {
            _log_with_date_time("quic.tx_udp_payload_size=" + text +
                                " is invalid (allowed: 0 or 1200..1452); using 0", Log::WARN);
        }
    }
    quic.recv_buffer_size       = tree.get("quic.recv_buffer_size", quic.max_datagram_size * 64U);
    quic.send_buffer_size       = tree.get("quic.send_buffer_size", quic.max_datagram_size * 64U);
    quic.h1_upstream            = tree.get("quic.h1_upstream", std::string()).c_str();
    quic.debug_disable_tcp      = tree.get("quic.debug_disable_tcp", false);
    quic.ping_interval_ms       = tree.get("quic.ping_interval_ms", 20000U);
    const auto udp_gso          = tree.get_optional<bool>("quic.udp_gso");
    quic.udp_gso                = udp_gso.value_or(true);
    quic.udp_gso_explicit       = udp_gso.has_value();
    quic.stateless_reset_secret = tree.get("quic.stateless_reset_secret", std::string()).c_str();

    constexpr uint32_t kMinIdleTimeoutMs = 10000U;
    if (quic.max_idle_timeout_ms < kMinIdleTimeoutMs) {
        _log_with_date_time(
            "quic.max_idle_timeout_ms=" + std::to_string(quic.max_idle_timeout_ms) +
            " is too small (minimum " + std::to_string(kMinIdleTimeoutMs) + " ms); reset to " +
            std::to_string(kMinIdleTimeoutMs) + " ms",
            Log::ERROR);
        quic.max_idle_timeout_ms = kMinIdleTimeoutMs;
    }

    if (quic.ping_interval_ms > 0 && quic.ping_interval_ms >= quic.max_idle_timeout_ms / 2) {
        uint32_t adjusted = quic.max_idle_timeout_ms / 3;
        _log_with_date_time(
            "quic.ping_interval_ms=" + std::to_string(quic.ping_interval_ms) +
            " must be less than quic.max_idle_timeout_ms=" + std::to_string(quic.max_idle_timeout_ms) +
            "; reset to " + std::to_string(adjusted) + " ms",
            Log::ERROR);
        quic.ping_interval_ms = adjusted;
    }

#ifndef ENABLE_QUIC
    if (quic.enabled) {
        _log_with_date_time("quic.enabled=true but ENABLE_QUIC was OFF at build time", Log::FATAL);
    }
#endif
    if (quic.enabled && experimental.pipeline_num > 0) {
        _log_with_date_time(
            "quic.enabled=true with pipeline_num>0: QUIC will be tried first per session, "
            "pipeline will be used as fallback if QUIC stream open fails",
            Log::WARN);
    }

    tun.tun_name = tree.get("tun.tun_name", std::string()).c_str();
    tun.net_ip   = tree.get("tun.net_ip", std::string()).c_str();
    tun.net_mask = tree.get("tun.net_mask", std::string()).c_str();
    tun.net_ipv6 = tree.get("tun.net_ipv6", std::string()).c_str();
    const int ipv6_prefix = tree.get("tun.net_ipv6_prefix", 64);
    if (ipv6_prefix < 0 || ipv6_prefix > 128) {
        _log_with_date_time("[tun] net_ipv6_prefix out of range, using 64", Log::ERROR);
        tun.net_ipv6_prefix = 64;
    } else {
        tun.net_ipv6_prefix = static_cast<uint8_t>(ipv6_prefix);
    }
    tun.mtu            = tree.get("tun.mtu", default_tun_mtu);
    tun.tun_fd         = tree.get("tun.tun_fd", default_tun_fd);
    tun.redirect_local = tree.get("tun.redirect_local", false);

    dns.enabled          = tree.get("dns.enabled", false);
    dns.port             = tree.get("dns.port", default_dns_port);
    dns.udp_timeout      = tree.get("dns.udp_timeout", default_dns_udp_timeout);
    dns.udp_recv_buf     = tree.get("dns.udp_recv_buf", default_dns_udp_recv_buf);
    dns.udp_socket_buf   = tree.get("dns.udp_socket_buf", default_dns_udp_socket_buf);
    dns.gfwlist          = tree.get("dns.gfwlist", std::string()).c_str();
    dns.enable_cached    = tree.get("dns.enable_cached", false);
    dns.enable_ping_test = tree.get("dns.enable_ping_test", false);

    load_dns(tree);

    route.enabled              = tree.get("route.enabled", false);
    route.proxy_type           = (RouteType)tree.get("route.proxy_type", (int)RouteType::route_all);
    route.cn_mainland_ips_file = tree.get("route.cn_mainland_ips_file", std::string()).c_str();
    route.white_ips            = tree.get("route.white_ips", std::string()).c_str();
    route.proxy_ips            = tree.get("route.proxy_ips", std::string()).c_str();

    if (route.enabled) {
        if (run_type == CLIENT_TUN) {
            const auto load_ips = [](IPMatcher& matcher, const tp::string& filename, const char* key) {
                size_t ipv4_count = 0;
                size_t ipv6_count = 0;
                if (!matcher.load_from_file(filename, ipv4_count, ipv6_count) && !filename.empty()) {
                    _log_with_date_time("[route] cannot load " + tp::string(key) + " from file " + filename, Log::WARN);
                }
                _log_with_date_time("[route] load " + tp::to_string(ipv4_count) + " IPv4 + " +
                                   tp::to_string(ipv6_count) + " IPv6 " + key + " from file " + filename);
            };
            load_ips(route._cn_mainland_ips_matcher, route.cn_mainland_ips_file, "cn_mainland_ips");
            load_ips(route._white_ips_matcher, route.white_ips, "white_ips");
            load_ips(route._proxy_ips_matcher, route.proxy_ips, "proxy_ips");

            if (route.proxy_type == RouteType::route_gfwlist && !dns.enabled) {
                _log_with_date_time("[route] route_gfwlist need dns with gfw's list support!", Log::ERROR);
            }

            _log_with_date_time("[route] type: " + tp::to_string(route.proxy_type));
        } else {
            _log_with_date_time("[route] Now cannot enable route std::function without tun mode!", Log::ERROR);
        }
    } else {
        if (run_type == CLIENT_TUN) {
            _log_with_date_time("[tun] tun mode need route's config support!", Log::WARN);
        }
    }

    const auto hash_str = get_remote_addr() + ":" + tp::to_string(get_remote_port());
    compare_hash        = get_hashCode(hash_str);
    _log_with_date_time_ALL("[config] has loaded [" + hash_str + "] in hashCode: " + tp::to_string(compare_hash));

    _unguard;
}

void Config::load_dns(const boost::property_tree::ptree& tree) {
    _guard;

    if (!dns.enabled) {
        return;
    }
    if (!dns.gfwlist.empty()) {
        size_t count = 0;
        if (dns._gfwlist_matcher.load_from_file(dns.gfwlist, count)) {
            if (count == 0) {
                dns.enabled = false;
                _log_with_date_time("[dns] '" + dns.gfwlist + "' is empty!", Log::ERROR);
            } else {
                _log_with_date_time("[dns] loaded " + tp::to_string(count) + " domains from " + dns.gfwlist, Log::WARN);
            }
        } else {
            dns.enabled = false;
            _log_with_date_time("[dns] cannot open '" + dns.gfwlist + "' file to read!", Log::ERROR);
        }
    } else {
        dns.enabled = false;
        _log_with_date_time("[dns] please fill 'dns.gfwlist' as filename!", Log::ERROR);
    }

    if (dns.enabled) {
        if (tree.get_child_optional("dns.up_dns_server")) {
            for (const auto& item : tree.get_child("dns.up_dns_server")) {
                dns.up_dns_server.emplace_back(item.second.get_value<std::string>().c_str());
            }
        }

        if (dns.up_dns_server.empty()) {
            _log_with_date_time("[dns] up_dns_server is empty, filled by default up stream server!", Log::WARN);
            dns.up_dns_server.emplace_back("119.29.29.29");
            dns.up_dns_server.emplace_back("223.5.5.5");
        }

        if (tree.get_child_optional("dns.up_gfw_dns_server")) {
            for (const auto& item : tree.get_child("dns.up_gfw_dns_server")) {
                dns.up_gfw_dns_server.emplace_back(item.second.get_value<std::string>().c_str());
            }
        }

        if (dns.up_gfw_dns_server.empty()) {
            _log_with_date_time("[dns] up_gfw_dns_server is empty, filled by default up stream server!", Log::WARN);
            dns.up_gfw_dns_server.emplace_back("8.8.8.8");
        }
        for (const auto* servers : {&dns.up_dns_server, &dns.up_gfw_dns_server}) {
            for (const auto& server : *servers) {
                boost::system::error_code ec;
                boost::asio::ip::make_address(server, ec);
                if (ec) {
                    throw std::runtime_error((tp::string("[dns] upstream must be an IPv4 or IPv6 literal: ") + server).c_str());
                }
            }
        }
    }
    _unguard;
}

bool Config::try_prepare_pipeline_proxy_icmp(bool is_ipv4) {
    _guard;
    if (experimental.pipeline_proxy_icmp) {
        // std::set this icmp false first
        experimental.pipeline_proxy_icmp = false;

        if (!is_ipv4) {
            _log_with_date_time("Pipeline proxy icmp can only run in ipv4", Log::ERROR);
            return false;
        }

        if (get_experimental().pipeline_num == 0) {
            _log_with_date_time(
              "Pipeline proxy ICMP message need to enable pipeline (std::set pipeline_num as non zero)", Log::ERROR);
            return false;
        }

        if (get_run_type() != Config::SERVER) {
            if (get_run_type() != Config::NAT) {
                _log_with_date_time("Pipeline proxy icmp can only run in NAT & SERVER type", Log::ERROR);
                return false;
            }

            if (!icmpd::get_icmpd_lock()) {
                _log_with_date_time("Pipeline proxy icmp disabled in this process, cannot get lock, it can only run in "
                                    "one process of host",
                  Log::WARN);
                return false;
            }
        }

        experimental.pipeline_proxy_icmp = true;
        return true;
    }

    return false;
    _unguard;
}

bool Config::sip003() {
    _guard;
    char* JSON = getenv("SS_PLUGIN_OPTIONS");
    if (JSON == nullptr) {
        return false;
    }
    populate(JSON);
    switch (run_type) {
        case SERVER:
            local_addr = getenv("SS_REMOTE_HOST");
            local_port = atoi(getenv("SS_REMOTE_PORT"));
            break;
        case CLIENT:
        case NAT:
        case CLIENT_TUN:
            throw std::runtime_error(tp::string("SIP003 with wrong run_type").c_str());
        case FORWARD:
            remote_addr = getenv("SS_REMOTE_HOST");
            remote_port = atoi(getenv("SS_REMOTE_PORT"));
            local_addr  = getenv("SS_LOCAL_HOST");
            local_port  = atoi(getenv("SS_LOCAL_PORT"));
            break;
    }
    return true;
    _unguard;
}

void Config::prepare_ssl_context(boost::asio::ssl::context& ssl_context, tp::string& plain_http_response) {
    _guard;

    auto* native_context = ssl_context.native_handle();

    long options = SSL_OP_ALL;              // Enable all bug workarounds for compatibility
    options |= SSL_OP_NO_SSLv2;             // Disable SSLv2
    options |= SSL_OP_NO_SSLv3;             // Disable SSLv3
    options |= SSL_OP_NO_TLSv1;             // Disable TLSv1 (Required for A+ rating)
    options |= SSL_OP_NO_TLSv1_1;           // Disable TLSv1.1 (Required for A+ rating)
    options |= SSL_OP_SINGLE_DH_USE;        // Ensure a new key is generated for every DH exchange
    options |= SSL_OP_NO_COMPRESSION;       // Disable compression (Prevents CRIME attacks, required for A+ rating)

    SSL_CTX_set_options(native_context, options);

    if (!ssl.curves.empty()) {
        if (SSL_CTX_set1_curves_list(native_context, ssl.curves.c_str()) != 1) {
            throw std::invalid_argument("Invalid TLS curve list");
        }
    }
    if (run_type == Config::SERVER) {
        ssl_context.use_certificate_chain_file(ssl.cert.c_str());
        ssl_context.set_password_callback(
          [this](size_t, context_base::password_purpose) { return this->ssl.key_password.c_str(); });
        ssl_context.use_private_key_file(ssl.key.c_str(), context::pem);
        if (ssl.prefer_server_cipher) {
            SSL_CTX_set_options(native_context, SSL_OP_CIPHER_SERVER_PREFERENCE);
        }
        if (!ssl.alpn.empty()) {
            SSL_CTX_set_alpn_select_cb(
              native_context,
              [](SSL*, const unsigned char** out, unsigned char* outlen, const unsigned char* in, unsigned int inlen,
                void* config) -> int {
                  _guard;
                  if (SSL_select_next_proto((unsigned char**)out, outlen,
                        (unsigned char*)(((Config*)config)->ssl.alpn.c_str()),
                        (unsigned int)((Config*)config)->ssl.alpn.length(), in, inlen) != OPENSSL_NPN_NEGOTIATED) {
                      return SSL_TLSEXT_ERR_ALERT_FATAL;
                  }
                  return SSL_TLSEXT_ERR_OK;
                  _unguard;
              },
              this);
        }
        if (ssl.reuse_session) {
            SSL_CTX_set_timeout(native_context, ssl.session_timeout);
            if (!ssl.session_ticket) {
                SSL_CTX_set_options(native_context, SSL_OP_NO_TICKET);
            }
        } else {
            SSL_CTX_set_session_cache_mode(native_context, SSL_SESS_CACHE_OFF);
            SSL_CTX_set_options(native_context, SSL_OP_NO_TICKET);
        }

        if (!ssl.plain_http_response.empty()) {
            tp::ifstream ifs(ssl.plain_http_response.c_str(), std::ios::binary);
            if (!ifs.is_open()) {
                throw std::runtime_error((ssl.plain_http_response + tp::string(": ") + strerror(errno)).c_str());
            }
            plain_http_response = tp::string(std::istreambuf_iterator<char>(ifs), std::istreambuf_iterator<char>());
        }
    } else {
        if (ssl.sni.empty()) {
            ssl.sni = remote_addr;
        }
        if (ssl.verify) {
            ssl_context.set_verify_mode(verify_peer);
            if (ssl.cert.empty()) {
#if !defined(_WIN32) && !(defined(__APPLE__) && !TARGET_OS_IPHONE)
                ssl_context.set_default_verify_paths();
#endif
#ifdef _WIN32
                size_t loaded_roots = 0;
                HCERTSTORE h_store = CertOpenSystemStore(0, _T("ROOT"));
                if (h_store) {
                    X509_STORE* store        = SSL_CTX_get_cert_store(native_context);
                    PCCERT_CONTEXT p_context = nullptr;
                    while ((p_context = CertEnumCertificatesInStore(h_store, p_context))) {
                        const unsigned char* encoded_cert = p_context->pbCertEncoded;
                        X509* x509                        = d2i_X509(nullptr, &encoded_cert, p_context->cbCertEncoded);
                        if (x509) {
                            if (X509_STORE_add_cert(store, x509) == 1) {
                                ++loaded_roots;
                            }
                            X509_free(x509);
                        }
                    }
                    CertCloseStore(h_store, 0);
                }
                _log_with_date_time("Windows native trust roots loaded: " + tp::to_string(loaded_roots),
                                    loaded_roots ? Log::INFO : Log::WARN);
#endif // _WIN32
#if defined(__APPLE__) && !TARGET_OS_IPHONE
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

                size_t loaded_roots = 0;
                SecKeychainRef systemRoots = nullptr;
                auto status =
                  SecKeychainOpen("/System/Library/Keychains/SystemRootCertificates.keychain", &systemRoots);
                if (status == noErr) {
                    CFArrayRef currentSearchList = nullptr;
                    status                       = SecKeychainCopySearchList(&currentSearchList);
                    if (status == noErr) {

                        const CFIndex Capacity = 5;
                        CFMutableArrayRef newSearchList =
                          CFArrayCreateMutableCopy(nullptr, Capacity, currentSearchList);
                        CFRelease(currentSearchList);

                        CFArrayAppendValue(newSearchList, systemRoots);

                        CFMutableDictionaryRef dictRef = CFDictionaryCreateMutable(
                          nullptr, Capacity, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);

                        CFDictionaryAddValue(dictRef, kSecClass, kSecClassCertificate);
                        CFDictionaryAddValue(dictRef, kSecMatchLimit, kSecMatchLimitAll);
                        CFDictionaryAddValue(dictRef, kSecReturnRef, kCFBooleanTrue);
                        CFDictionaryAddValue(dictRef, kSecMatchSearchList, newSearchList);

                        CFArrayRef result = nullptr;
                        status            = SecItemCopyMatching(dictRef, (CFTypeRef*)&result);
                        if (status == noErr) {
                            auto* store         = SSL_CTX_get_cert_store(native_context);
                            const CFIndex count = CFArrayGetCount(result);
                            for (int i = 0; i < count; i++) {
                                auto* item = (SecKeychainItemRef)CFArrayGetValueAtIndex(result, i);

                                void* certData    = nullptr;
                                UInt32 certLength = 0;
                                status            = SecKeychainItemCopyAttributesAndData(
                                  item, nullptr, nullptr, nullptr, &certLength, &certData);

                                if (status == noErr && certData != nullptr) {
                                    /*required because d2i_X509 is modifying pointer */
                                    const auto* ptr = static_cast<const unsigned char*>(certData);
                                    auto* cert      = d2i_X509(nullptr, &ptr, certLength);
                                    if (cert == nullptr) {
                                        SecKeychainItemFreeAttributesAndData(nullptr, certData);
                                        continue;
                                    }
                                    if (X509_STORE_add_cert(store, cert) == 1) {
                                        ++loaded_roots;
                                    }
                                    X509_free(cert);
                                    SecKeychainItemFreeAttributesAndData(nullptr, certData);
                                }
                            }
                            CFRelease(result);
                        }

                        CFRelease(dictRef);
                        CFRelease(newSearchList);
                    }
                    CFRelease(systemRoots);
                }
                _log_with_date_time("macOS native trust roots loaded: " + tp::to_string(loaded_roots),
                                    loaded_roots ? Log::INFO : Log::WARN);
#pragma clang diagnostic pop
#endif // __APPLE__ && !TARGET_OS_IPHONE
            } else {
                ssl_context.load_verify_file(ssl.cert.c_str());
            }
            if (ssl.verify_hostname) {
#if BOOST_VERSION >= 107300
                ssl_context.set_verify_callback(host_name_verification(ssl.sni.c_str()));
#else
                ssl_context.set_verify_callback(rfc2818_verification(ssl.sni.c_str()));
#endif
            }
            X509_VERIFY_PARAM* param = X509_VERIFY_PARAM_new();
            X509_VERIFY_PARAM_set_flags(param, X509_V_FLAG_PARTIAL_CHAIN);
            SSL_CTX_set1_param(native_context, param);
            X509_VERIFY_PARAM_free(param);
        } else {
            ssl_context.set_verify_mode(verify_none);
        }
        if (!ssl.alpn.empty()) {
            SSL_CTX_set_alpn_protos(
              native_context, (unsigned char*)(ssl.alpn.c_str()), (unsigned int)ssl.alpn.length());
        }
        if (ssl.fingerprint == "chrome") {
            tp::configure_chrome_context(native_context, tp::ChromeTransport::Tcp, ssl.cipher, ssl.cipher_tls13,
                                         ssl.curves);
        }
        if (ssl.reuse_session) {
            // ponytail: explicit client reuse needs a bounded, per-context/peer cache.
            _log_with_date_time("ssl.reuse_session is ignored for clients: session reuse is not implemented", Log::WARN);
            if (!ssl.session_ticket && ssl.fingerprint != "chrome") {
                SSL_CTX_set_options(native_context, SSL_OP_NO_TICKET);
            }
        } else if (ssl.fingerprint != "chrome") {
            SSL_CTX_set_options(native_context, SSL_OP_NO_TICKET);
        }
    }

    if (!ssl.cipher.empty()) {
        if (SSL_CTX_set_cipher_list(native_context, ssl.cipher.c_str()) != 1) {
            throw std::invalid_argument("Invalid TLS cipher list");
        }
    }

    if (!ssl.cipher_tls13.empty() || run_type == Config::SERVER) {
        configure_boringssl_tls13(native_context, ssl.cipher_tls13.empty() ?
          tp::string("TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256") : ssl.cipher_tls13);
    }

    if (Log::keylog != nullptr) {
#if defined(ENABLE_SSL_KEYLOG) && !defined(ENABLE_QUIC)
        SSL_CTX_set_keylog_callback(native_context, [](const SSL*, const char* line) {
            fprintf(Log::keylog, "%s\n", line);
            fflush(Log::keylog);
        });
#else
        _log_with_date_time("SSL KeyLog is not supported", Log::WARN);
#endif
    }

    _unguard;
}

void Config::prepare_ssl_reuse(SSLSocket& socket) const {
    _guard;
    auto* ssl_handle = socket.native_handle();
    if (run_type != Config::SERVER && ssl.fingerprint == "chrome") {
        tp::configure_chrome_ssl(ssl_handle, tp::ChromeTransport::Tcp, ssl.curves);
    }
    if (!ssl.sni.empty()) {
        SSL_set_tlsext_host_name(ssl_handle, ssl.sni.c_str());
    }
    _unguard;
}

tp::string Config::SHA224(const tp::string& message) {
    _guard;

    uint8_t digest[EVP_MAX_MD_SIZE];
    char mdString[MAX_PASSWORD_LENGTH + 1];
    unsigned int digest_len = 0;
    EVP_MD_CTX* ctx         = nullptr;
    if ((ctx = EVP_MD_CTX_new()) == nullptr) {
        throw std::runtime_error(tp::string("[sha224] could not create hash context").c_str());
    }
    if (EVP_DigestInit_ex(ctx, EVP_sha224(), nullptr) == 0) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error(tp::string("[sha224] could not initialize hash context").c_str());
    }
    if (EVP_DigestUpdate(ctx, message.c_str(), message.length()) == 0) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error(tp::string("[sha224] could not update hash").c_str());
    }
    if (EVP_DigestFinal_ex(ctx, (unsigned char*)digest, &digest_len) == 0) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error(tp::string("[sha224] could not output hash").c_str());
    }

    if (digest_len * 2 >= MAX_PASSWORD_LENGTH) {
        throw std::runtime_error(tp::string("[sha224] password length is too large").c_str());
    }

    for (unsigned int i = 0; i < digest_len; ++i) {
        snprintf((mdString + (i << 1)), 3, "%02x", (unsigned int)digest[i]);
    }
    gsl::at(mdString, digest_len << 1) = '\0';
    EVP_MD_CTX_free(ctx);
    return tp::string((const char*)mdString);

    _unguard;
}
