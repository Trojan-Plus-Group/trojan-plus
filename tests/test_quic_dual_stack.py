#!/usr/bin/env python3
"""Check server family selection. Pass BINARY to also run QUIC, TLS and pipeline integration.

In a privileged container, add documentation address 2001:db8:7470::1/128 to lo
and configure /etc/hosts:
    127.0.0.1 quic-dual-stack.test quic-dual-loopback.test
    ::1 quic-dual-loopback.test
    2001:db8:7470::1 quic-dual-stack.test
Integration also needs iptables and ip6tables for local loss and send-error fixtures.
Set QV6_LOG_DIR to keep evidence outside the repository.
"""
import contextlib
from datetime import datetime
import http.server
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/LinuxFullTest/config"
GLOBAL_IPV6 = "2001:db8:7470::1"
HOST = "quic-dual-stack.test"
LOOPBACK_HOST = "quic-dual-loopback.test"
PAYLOAD = b"QUIC dual-stack response\n" * 1024


def unit(work):
    # Pin ownership and both creation sites: replacing an endpoint must not start a new run.
    service = (ROOT / "src/core/service.h").read_text()
    creation = (ROOT / "src/core/service.cpp").read_text()
    assert "std::shared_ptr<AddressPreference> m_address_preference;" in service, (
        "IPv6 fallback state must belong to one Service run"
    )
    assert creation.count("m_quic_tls_ctx, m_address_preference)") == 2
    # Compile the production parser assignment; integration loads whole config files.
    source = (ROOT / "src/core/config.cpp").read_text()
    assert '"quic.prefer_ipv6"' not in source
    assignment = next(line for line in source.splitlines() if 'tree.get("prefer_ipv6",' in line)
    cpp = work / "preference.cpp"
    cpp.write_text(r'''
#include <boost/property_tree/json_parser.hpp>
#include <cassert>
#include <sstream>
#include <string_view>
#include "core/address_preference.h"

bool parse(const char* json) {
    boost::property_tree::ptree tree;
    std::istringstream input(json);
    boost::property_tree::read_json(input, tree);
    bool prefer_ipv6;
    PARSE
    return prefer_ipv6;
}

int main() {
    using boost::asio::ip::make_address_v6;
    for (const char* source : {"2001:db8::1", "2a01::1", "3fff::1"}) {
        assert(usable_ipv6_source(make_address_v6(source)));
    }
    for (const char* source : {"1fff::1", "4000::1", "fec0::1", "fd00::1", "fe80::1",
                               "::1", "::", "::ffff:1.2.3.4", "ff02::1"}) {
        assert(!usable_ipv6_source(make_address_v6(source)));
    }
    const bool preferred = parse(R"({"prefer_ipv6":true})");
    const bool disabled = parse("{}");
    assert(preferred && !disabled);
    assert(!parse(R"({"prefer_ipv6":false})"));
    assert(!parse(R"({"quic":{"prefer_ipv6":true}})"));
    AddressPreference policy;
    const auto available = [] { return true; };
    const auto unavailable = [] { return false; };
    const auto unused = [] { assert(false); return false; };
    assert(policy.choose(preferred, true, true, available).ipv6);
    assert(!policy.choose(preferred, true, true, unavailable).ipv6);
    assert(!policy.choose(disabled, true, true, unused).ipv6);
    assert(!policy.choose(preferred, true, false, unused).ipv6);
    assert(policy.choose(disabled, false, true, unavailable).ipv6);
    using Failure = AddressPreference::Failure;
    assert(policy.ipv6_failed() == Failure::counted && policy.ipv6_failed() == Failure::counted);
    policy.ipv6_succeeded();
    assert(policy.ipv6_failed() == Failure::counted && policy.ipv6_failed() == Failure::counted);
    assert(policy.choose(preferred, true, true, available).ipv6);
    assert(policy.ipv6_failed() == Failure::fallback && policy.ipv6_failed() == Failure::already_sticky);
    AddressPreference next_run;
    assert(next_run.choose(preferred, true, true, available).ipv6);
    policy.ipv6_succeeded();
    assert(!policy.choose(preferred, true, true, unused).ipv6);
    assert(policy.choose(preferred, false, true, unavailable).ipv6);

    using namespace std::chrono_literals;
    const auto start = AddressPreference::Clock::time_point{};
    const auto stick = [](AddressPreference& p, auto now) {
        assert(p.ipv6_failed(now) == Failure::counted);
        assert(p.ipv6_failed(now) == Failure::counted);
        assert(p.ipv6_failed(now) == Failure::fallback);
    };
    AddressPreference failures;
    assert(!failures.ipv4_failed());
    stick(failures, start);
    assert(!failures.ipv4_failed() && !failures.ipv4_failed());
    failures.ipv4_succeeded();
    assert(!failures.ipv4_failed() && !failures.ipv4_failed());
    assert(!failures.choose(preferred, true, true, unused, start).ipv6);
    const auto* reason = failures.ipv4_failed();
    assert(reason && std::string_view(reason).find("IPv4 failed 3 times") != std::string_view::npos);
    assert(failures.choose(preferred, true, true, available, start).ipv6);
    stick(failures, start + 1min);
    assert(!failures.choose(preferred, true, true, unused, start + 10min).ipv6);

    AddressPreference aged;
    stick(aged, start);
    assert(!aged.choose(preferred, true, true, unused, start + 599s).ipv6);
    assert(!aged.choose(disabled, true, true, unused, start + 600s).ipv6);
    assert(!aged.choose(preferred, true, false, unused, start + 600s).ipv6);
    auto choice = aged.choose(preferred, true, true, available, start + 600s);
    assert(choice.ipv6 && std::string_view(choice.reason) == "prefer_ipv6");
    assert(std::string_view(choice.expiry_reason).find("600 s") != std::string_view::npos);
    assert(!aged.choose(preferred, true, true, available, start + 601s).expiry_reason);
    stick(aged, start + 601s);
    choice = aged.choose(preferred, true, true, unavailable, start + 1201s);
    assert(!choice.ipv6 && std::string_view(choice.reason) == "no local IPv6 route");
    assert(choice.expiry_reason);
}
'''.replace("PARSE", assignment))
    exe = work / "preference"
    subprocess.run([os.environ.get("CXX", "c++"), "-std=c++17", "-I", str(ROOT / "src"),
                    str(cpp), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
    print("PASS config default/true, ignored legacy key and shared family preference state")
    print("PASS IPv6 source must be in 2000::/3")


class Target(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(PAYLOAD)))
        self.end_headers()
        self.wfile.write(PAYLOAD)

    def log_message(self, *_):
        pass


def free_port(family, address):
    with socket.socket(family) as listener:
        listener.bind((address, 0))
        return listener.getsockname()[1]


def wait_log(proc, log, pattern, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        assert proc.poll() is None, f"process exited: {log}"
        if re.search(pattern, log.read_text(errors="replace")):
            return
        threading.Event().wait(0.02)
    raise AssertionError(f"missing {pattern}: {log}")


def fetch(proxy_port, target_port):
    import socks

    with socks.socksocket() as client:
        client.set_proxy(socks.SOCKS5, "127.0.0.1", proxy_port)
        client.settimeout(5)
        client.connect(("127.0.0.1", target_port))
        client.sendall(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
        with client.makefile("rb") as response:
            headers, body = response.read().split(b"\r\n\r\n", 1)
    assert b" 200 " in headers and body == PAYLOAD


def integration(binary, work):
    for host, ipv6 in ((HOST, GLOBAL_IPV6), (LOOPBACK_HOST, "::1")):
        addresses = {entry[4][0] for entry in socket.getaddrinfo(host, 0, type=socket.SOCK_DGRAM)}
        assert {ipv6, "127.0.0.1"} <= addresses

    @contextlib.contextmanager
    def start(name, config):
        path, log = work / f"{name}.json", work / f"{name}.log"
        path.write_text(json.dumps(config))
        with log.open("wb") as output:
            proc = subprocess.Popen([binary, "-c", str(path)], stdout=output, stderr=output)
        try:
            yield proc, log
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    @contextlib.contextmanager
    def server(name, address, port, target_port, gso, ipv6_only=False, quic=True, pipeline=False, idle_ms=30000):
        cfg = json.loads((FIXTURE / "quic_server_config.json").read_text())
        cfg.update(local_addr=address, local_port=port, remote_port=target_port)
        cfg["ssl"].update(cert=str(FIXTURE / "server.crt"), key=str(FIXTURE / "server.key"))
        cfg["tcp"].update(reuse_port=False, ipv6_only=ipv6_only)
        cfg["quic"].update(enabled=quic, udp_gso=gso, max_idle_timeout_ms=idle_ms, ping_interval_ms=0)
        cfg["experimental"].update(pipeline_num=int(pipeline))
        with start(name, cfg) as (proc, log):
            wait_log(proc, log, "QuicServerEndpoint: listening on UDP" if quic else "trojan plus service .* started")
            yield proc, log

    def client(name, remote, port, gso, quic=True, retry_ms=100, prefer_ipv6=True, pipeline=False, legacy=False):
        cfg = json.loads((FIXTURE / "quic_client_config.json").read_text())
        cfg.update(local_port=free_port(socket.AF_INET, "127.0.0.1"), remote_addr=remote, remote_port=port)
        cfg["ssl"]["cert"] = str(FIXTURE / "server.crt")
        cfg["tcp"].update(connect_time_out=1)
        cfg["quic"].update(enabled=quic, debug_disable_tcp=quic, udp_gso=gso, retry_connect_timeout_ms=retry_ms)
        if prefer_ipv6 is not None:
            cfg["prefer_ipv6"] = prefer_ipv6
        if legacy:
            cfg["quic"]["prefer_ipv6"] = True  # Deliberate unknown-key fixture.
        cfg["experimental"].update(pipeline_num=int(pipeline), pipeline_timeout=1 if pipeline else 600)
        return cfg["local_port"], start(name, cfg)

    def transfer(name, remote, port, target_port, srv, gso, peer=None, quic=True, **options):
        quic = quic and peer is not None
        proxy, running = client(name, remote, port, gso, quic=quic, **options)
        previous = srv[1].stat().st_size
        with running as (proc, log):
            if quic:
                wait_log(proc, log, "handshake completed \\(role=client")
            else:
                wait_log(proc, log, "trojan plus service .* started")
            fetch(proxy, target_port)
            text = srv[1].read_bytes()[previous:].decode(errors="replace")
            if quic:
                assert f"handshake completed (role=server, peer={peer}:" in text, text
                assert re.search(r"QuicProxySession: stream \d+ authenticated", text), text
            else:
                event = (r"PipelineSession handshake done!" if options.get("pipeline")
                         else r"session_id: \d+ authenticated")
                prefix = rf"\[tcp\] {re.escape(peer)}:\d+ [^\n]*?" if peer else ""
                assert re.search(prefix + event, text), text
            return log.read_text(errors="replace")

    def tcp_cases(target_port):
        for pipeline in (False, True):
            kind = "pipeline" if pipeline else "tls"
            port = free_port(socket.AF_INET6, "::")
            with server(kind, "::", port, target_port, False, quic=False, pipeline=pipeline) as srv:
                def tcp_transfer(name, remote, peer, **options):
                    return transfer(f"{kind}-{name}", remote, port, target_port, srv, False, peer,
                                    quic=False, pipeline=pipeline, **options)

                # Timeout first so the base binary hits the TCP deadline regression directly.
                rule = ["OUTPUT", "-d", GLOBAL_IPV6, "-p", "tcp", "--dport", str(port), "-j", "DROP"]
                subprocess.run(["ip6tables", "-I", *rule], check=True)
                try:
                    proxy, running = client(f"{kind}-blackhole", HOST, port, False, quic=False, pipeline=pipeline)
                    with running as (proc, log):
                        wait_log(proc, log, "trojan plus service .* started")
                        for attempt in range(4):
                            if pipeline and attempt:
                                # Wait for idle retirement so the next session creates a fresh pipeline.
                                wait_log(proc, log, rf"(got timeout to be destroyed[\s\S]*?){{{attempt}}}")
                            started = time.monotonic()
                            fetch(proxy, target_port)
                            elapsed = time.monotonic() - started
                            print(f"{kind} blackhole attempt {attempt + 1}: {elapsed:.3f} s")
                            assert (0.8 < elapsed < 3 if attempt < 3 else elapsed < 0.8), elapsed
                        text = log.read_text(errors="replace")
                        assert text.count(f"TCP server: connecting to [{GLOBAL_IPV6}]:") == 3, text
                        assert text.count("other family after TCP connect failure") == 3, text
                        assert text.count("IPv6 failed 3 times, using IPv4") == 1, text
                        assert "(sticky IPv4 fallback)" in text, text
                finally:
                    subprocess.run(["ip6tables", "-D", *rule], check=True)
                print(f"PASS {kind} IPv6 blackhole falls back within one connect timeout; sticky after three")

                tcp_transfer("prefer6", HOST, f"[{GLOBAL_IPV6}]")
                tcp_transfer("prefer4", HOST, "[::ffff:127.0.0.1]", prefer_ipv6=False)
                tcp_transfer("default", HOST, "[::ffff:127.0.0.1]", prefer_ipv6=None, legacy=True)
                for prefer in (False, True):
                    tcp_transfer(f"only4-{prefer}", "127.0.0.1", "[::ffff:127.0.0.1]", prefer_ipv6=prefer)
                    tcp_transfer(f"only6-{prefer}", "::1", "[::1]", prefer_ipv6=prefer)
                print(f"PASS {kind} dual-family and single-family transfers")

    def quic_recovery(target_port, gso, ipv4_action):
        port = free_port(socket.AF_INET6, "::")
        name = f"recovery-{gso}-{ipv4_action.lower()}"
        # OUTPUT drops can surface as send errors. INPUT drops simulate silent loss.
        chain = "INPUT" if ipv4_action == "DROP" else "OUTPUT"
        rule4 = [chain, "-d", "127.0.0.1", "-p", "udp", "--dport", str(port), "-j", ipv4_action]
        rule6 = ["INPUT", "-d", GLOBAL_IPV6, "-p", "udp", "--dport", str(port), "-j", "DROP"]
        with server(name, "::", port, target_port, gso, idle_ms=10000):
            proxy, running = client(f"{name}-client", HOST, port, gso)
            subprocess.run(["ip6tables", "-I", *rule6], check=True)
            try:
                with running as (proc, log):
                    wait_log(proc, log, r"handshake completed \(role=client, peer=127\.0\.0\.1:")
                    fetch(proxy, target_port)
                    before = log.read_text(errors="replace")
                    assert before.count("handshake timeout") == 3, before
                    assert "(sticky IPv4 fallback)" in before, before
                    subprocess.run(["iptables", "-I", *rule4], check=True)
                    started = time.monotonic()
                    try:
                        subprocess.run(["ip6tables", "-D", *rule6], check=True)
                        rule6 = None
                        # Allow the 10 s negotiated idle timeout plus three handshake deadlines.
                        wait_log(proc, log, rf"handshake completed \(role=client, peer=\[{GLOBAL_IPV6}\]:", timeout=20)
                        fetch(proxy, target_port)
                        elapsed = time.monotonic() - started
                        after = log.read_text(errors="replace")[len(before):]
                        failure = "handshake timeout" if ipv4_action == "DROP" else "IPv4 handshake send failed:"
                        assert after.count(failure) == 3, after
                        assert after.count("(sticky IPv4 fallback)") == 3, after
                        assert after.count("IPv4 failed 3 times while in IPv4 fallback, retrying IPv6") == 1, after
                        assert f"connecting to [{GLOBAL_IPV6}]:{port} (prefer_ipv6)" in after, after
                    finally:
                        subprocess.run(["iptables", "-D", *rule4], check=True)
            finally:
                if rule6 is not None:
                    subprocess.run(["ip6tables", "-D", *rule6], check=True)
        print(f"PASS QUIC IPv4 {ipv4_action} recovers to IPv6 without restart: {elapsed:.3f} s (GSO={gso})")

    with http.server.HTTPServer(("127.0.0.1", 0), Target) as target:
        worker = threading.Thread(target=target.serve_forever)
        worker.start()
        try:
            target_port = target.server_port
            tcp_cases(target_port)
            for gso in (False, True):
                port = free_port(socket.AF_INET6, "::")
                with server(f"dual-{gso}", "::", port, target_port, gso) as srv:
                    text = transfer(f"prefer-{gso}", HOST, port, target_port, srv, gso, f"[{GLOBAL_IPV6}]")
                    assert "(prefer_ipv6)" in text
                    text = transfer(f"prefer4-{gso}", HOST, port, target_port, srv, gso,
                                    "[::ffff:127.0.0.1]", prefer_ipv6=False)
                    assert "(prefer_ipv6=false)" in text
                    transfer(f"default-{gso}", HOST, port, target_port, srv, gso,
                             "[::ffff:127.0.0.1]", prefer_ipv6=None, legacy=True)
                    text = transfer(f"loopback-{gso}", LOOPBACK_HOST, port, target_port, srv, gso,
                                    "[::ffff:127.0.0.1]")
                    assert "(no local IPv6 route)" in text
                    for prefer in (False, True):
                        transfer(f"literal6-{gso}-{prefer}", "::1", port, target_port, srv, gso,
                                 "[::1]", prefer_ipv6=prefer)
                        transfer(f"literal4-{gso}-{prefer}", "127.0.0.1", port, target_port, srv, gso,
                                 "[::ffff:127.0.0.1]", prefer_ipv6=prefer)
                    transfer(f"tcp4-{gso}", "127.0.0.1", port, target_port, srv, gso)
                    transfer(f"tcp6-{gso}", "::1", port, target_port, srv, gso)
                print(f"PASS one :: server transfers over TCP and QUIC on both families (GSO={gso})")

                port = free_port(socket.AF_INET, "127.0.0.1")
                with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as blackhole:
                    blackhole.bind((GLOBAL_IPV6, port))
                    with server(f"v4-{gso}", "127.0.0.1", port, target_port, gso) as srv:
                        proxy, running = client(f"fallback-{gso}", HOST, port, gso)
                        with running as (proc, log):
                            wait_log(proc, log, r"connecting to \[2001:db8:7470::1\]")
                            started = time.monotonic()
                            wait_log(proc, log, r"handshake completed \(role=client, peer=127\.0\.0\.1:")
                            elapsed = time.monotonic() - started
                            text = log.read_text(errors="replace")
                            assert text.count("QuicClientEndpoint: handshake timeout") == 3, text
                            assert text.count("IPv6 failed 3 times, using IPv4") == 1, text
                            assert "(sticky IPv4 fallback)" in text
                            fetch(proxy, target_port)
                            wait_log(*srv, r"QuicProxySession: stream \d+ authenticated")
                print(f"PASS IPv6 blackhole fallback after three timeouts: {elapsed:.3f} s (GSO={gso})")
                for action in ("DROP", "REJECT"):
                    quic_recovery(target_port, gso, action)

                # A local reject makes sendto/sendmsg fail without changing routing.
                port = free_port(socket.AF_INET, "127.0.0.1")
                rule = ["OUTPUT", "-d", GLOBAL_IPV6, "-p", "udp", "--dport", str(port), "-j", "REJECT"]
                subprocess.run(["ip6tables", "-I", *rule], check=True)
                try:
                    with server(f"reject-v4-{gso}", "127.0.0.1", port, target_port, gso) as srv:
                        proxy, running = client(f"reject-{gso}", HOST, port, gso, retry_ms=30_000)
                        with running as (proc, log):
                            wait_log(proc, log, r"handshake completed \(role=client, peer=127\.0\.0\.1:", timeout=5)
                            text = log.read_text(errors="replace")
                            assert text.count("IPv6 handshake send failed:") == 3, text
                            assert "handshake timeout" not in text, text
                            assert text.count("IPv6 failed 3 times, using IPv4") == 1, text
                            fetch(proxy, target_port)
                            wait_log(*srv, r"QuicProxySession: stream \d+ authenticated")
                    _, running = client(f"reject-v6-only-{gso}", GLOBAL_IPV6, port, gso, retry_ms=1000)
                    with running as (proc, log):
                        wait_log(proc, log, "IPv6 failed 3 times, using IPv4")
                        wait_log(proc, log, r"(\(server has no A\)[\s\S]*?){6}", timeout=8)
                        attempts = [datetime.fromisoformat(line.split("]", 1)[0][1:])
                                    for line in log.read_text(errors="replace").splitlines()
                                    if "(server has no A)" in line]
                        # Attempts 1–4 may be immediate; 5 and 6 must honor retry_ms.
                        gaps = [(attempts[i] - attempts[i - 1]).total_seconds() for i in (4, 5)]
                        assert min(gaps) >= 0.9, f"IPv6-only retry loop: gaps {gaps}; {log}"
                    print(f"PASS IPv6-only send errors use configured retry delay after threshold (GSO={gso})")
                finally:
                    subprocess.run(["ip6tables", "-D", *rule], check=True)
                print(f"PASS three immediate IPv6 send failures bypass 30 s retry delay (GSO={gso})")

            port = free_port(socket.AF_INET6, "::")
            with server("v6-only", "::", port, target_port, False, ipv6_only=True) as srv:
                transfer("v6-only-client", "::1", port, target_port, srv, False, "[::1]")
                with socket.socket() as tcp:
                    tcp.settimeout(1)
                    assert tcp.connect_ex(("127.0.0.1", port)) != 0
                _, running = client("v6-only-reject4", "127.0.0.1", port, False)
                with running as (proc, log):
                    wait_log(proc, log, "QuicClientEndpoint: handshake timeout")
                    assert "handshake completed" not in log.read_text(errors="replace")
                assert "::ffff:" not in srv[1].read_text(errors="replace")
            print("PASS tcp.ipv6_only rejects IPv4 over TCP and QUIC")
        finally:
            target.shutdown()
            worker.join()


def main():
    # ponytail: keep privileged IPv6 and hosts setup in the container command.
    work = Path(tempfile.mkdtemp(prefix="quic-dual-stack-", dir=os.environ.get("QV6_LOG_DIR")))
    print(f"Artifacts: {work}")
    if "--integration-only" not in sys.argv:
        unit(work)
    if len(sys.argv) > 1:
        integration(str(Path(sys.argv[1]).resolve()), work)


if __name__ == "__main__":
    main()
