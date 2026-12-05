#!/usr/bin/env python3
"""Exercise production TCP connect, TLS cancellation and protection on real sockets."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
transport = (ROOT / "src/quic/outbound_transport.cpp").read_text()
connect = transport[transport.index("    void async_connect("):transport.index("    void async_read_some(")]
cancel = transport[transport.index("    void cancel("):transport.index("    void close(")]
utils = (ROOT / "src/core/utils.cpp").read_text()
connector = utils[utils.index("namespace {\nstruct ServerConnect"):utils.index("\nsize_t streambuf_append(")]
program = r'''
#include <boost/asio.hpp>
#include <boost/asio/ssl/stream_base.hpp>
#include <cassert>
#include <functional>
#include <memory>
#include <string>
#include <sys/socket.h>
#include "core/address_preference.h"
namespace tp {
using namespace std;
template<class Handler> Handler bind_mem_alloc(Handler handler) { return handler; }
}
#define TP_MAKE_SHARED(T, ...) std::make_shared<T>(__VA_ARGS__)
using boost::asio::ip::tcp;
using boost::asio::ip::udp;
using Error = boost::system::error_code;
namespace Log { enum Level { ALL, INFO, WARN }; }
void _log_with_endpoint(tcp::endpoint, const std::string&, Log::Level = Log::ALL) {}
void _log_with_date_time(const std::string&, Log::Level) {}
std::string format_ip_endpoint(tcp::endpoint) { return {}; }
std::string format_host_port(const std::string&, uint16_t) { return {}; }
AddressPreference::Failure AddressPreference::record_ipv6_failure() { return ipv6_failed(); }
bool has_ipv6_route(boost::asio::io_context&, const udp::endpoint&) { return true; }
int protections = 0;
void android_protect_socket(int fd) {
    sockaddr_storage peer{};
    socklen_t size = sizeof(peer);
    assert(getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &size) == -1);
    assert(errno == ENOTCONN); // Protection must precede connect, not follow it.
    sockaddr_storage local{};
    size = sizeof(local);
    assert(getsockname(fd, reinterpret_cast<sockaddr*>(&local), &size) == 0);
    const auto port = local.ss_family == AF_INET ? reinterpret_cast<sockaddr_in&>(local).sin_port
                                                : reinterpret_cast<sockaddr_in6&>(local).sin6_port;
    assert(port == 0); // Fresh, unconnected descriptor on every retry.
    ++protections;
}
struct FakeSSL {
    tcp::socket socket;
    explicit FakeSSL(boost::asio::io_context& io) : socket(io) {}
    tcp::socket& next_layer() { return socket; }
    template<class Mode, class Handler>
    void async_handshake(Mode, Handler handler) {
        assert(socket.remote_endpoint().port() != 0);
        boost::asio::post(socket.get_executor(), [handler]() mutable { handler(Error{}); });
    }
};
struct Config {
    struct TCPConfig { bool no_delay = true, keep_alive = true, fast_open = false; int connect_time_out = 1; };
    TCPConfig get_tcp() const { return {}; }
    bool get_prefer_ipv6() const { return true; }
    void prepare_ssl_reuse(FakeSSL&) const {}
};
struct Resolver {
    boost::asio::io_context& io;
    tcp::resolver::results_type results;
    Error error;
    // Leave the posted result intact to also test cancellation after resolution is queued.
    void cancel() {}
    template<class Handler>
    void async_resolve(std::string, std::string, Handler handler) {
        boost::asio::post(io, [this, handler]() mutable { handler(error, results); });
    }
};
CONNECTOR
struct Transport : std::enable_shared_from_this<Transport> {
    boost::asio::io_context& m_io_ctx;
    FakeSSL m_socket;
    Resolver m_resolver;
    Config m_config;
    tcp::endpoint m_in_ep;
    std::shared_ptr<AddressPreference> m_address_preference = std::make_shared<AddressPreference>();
    bool m_cancelled = false;
    explicit Transport(boost::asio::io_context& io) : m_io_ctx(io), m_socket(io), m_resolver{io, {}, {}} {}
    CONNECT
    CANCEL
};
int main() {
    for (int mode = 0; mode < 8; ++mode) {
        boost::asio::io_context io;
        tcp::acceptor listener(io, {boost::asio::ip::address_v4::loopback(), 0});
        // Bound but not listening: reliably refuses connections without port races.
        tcp::acceptor refused6(io);
        refused6.open(tcp::v6());
        refused6.bind({boost::asio::ip::address_v6::loopback(), 0});
        tcp::acceptor refused4(io);
        refused4.open(tcp::v4());
        refused4.bind({boost::asio::ip::address_v4::loopback(), 0});
        auto transport = std::make_shared<Transport>(io);
        std::vector<tcp::endpoint> endpoints;
        if (mode == 1 || mode == 2 || mode == 5) endpoints.push_back(refused6.local_endpoint());
        if (mode == 2) endpoints.push_back(refused4.local_endpoint());
        else if (mode == 3) endpoints.push_back({boost::asio::ip::make_address("::ffff:127.0.0.1"), 1});
        else endpoints.push_back(listener.local_endpoint());
        transport->m_resolver.results = tcp::resolver::results_type::create(
            endpoints.begin(), endpoints.end(), "loopback", "0");
        if (mode == 4) transport->m_resolver.error = boost::asio::error::host_not_found;
        protections = 0;
        int success = 0, failure = 0;
        transport->async_connect("loopback", 0, [&] { ++success; }, [&] { ++failure; });
        assert(success == 0 && failure == 0);
        if (mode >= 5) {
            if (mode != 6) assert(io.poll_one() == 1); // Resolve finished, TCP timer armed.
            if (mode == 7) assert(io.run_one() == 1); // TCP connected, handshake completion queued.
            transport->cancel();
        }
        io.run_for(std::chrono::seconds(3));
        assert(io.stopped());
        assert(success == (mode < 2 ? 1 : 0));
        assert(failure == (mode < 2 ? 0 : 1));
        const int expected[] = {1, 2, 2, 0, 0, 1, 0, 1};
        assert(protections == expected[mode]);
    }
}
'''.replace("CONNECTOR", connector.replace("tcp::resolver& resolver", "Resolver& resolver")).replace(
    "    CONNECT", connect.replace(" override", "")).replace("    CANCEL", cancel.replace(" override", ""))
with tempfile.TemporaryDirectory(prefix="outbound-protect-") as directory:
    cpp = Path(directory) / "test.cpp"
    binary = Path(directory) / "test"
    cpp.write_text(program)
    subprocess.run(["c++", "-std=c++17", "-DBOOST_ASIO_NO_DEPRECATED", "-pthread", "-I", str(ROOT / "src"),
                    str(cpp), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print("Outbound socket protection and single-completion cancellation checks passed")
