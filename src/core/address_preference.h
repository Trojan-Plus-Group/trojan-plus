#ifndef ADDRESS_PREFERENCE_H
#define ADDRESS_PREFERENCE_H

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address_v6.hpp>
#include <boost/asio/ip/basic_resolver_results.hpp>
#include <boost/asio/ip/udp.hpp>
#include <chrono>
#include <optional>

bool has_ipv6_route(boost::asio::io_context& io, const boost::asio::ip::udp::endpoint& peer);

inline bool usable_ipv6_source(const boost::asio::ip::address_v6& source) {
    return (source.to_bytes()[0] & 0xe0) == 0x20;
}

class AddressPreference {
  public:
    using Clock = std::chrono::steady_clock;

    struct Choice {
        bool ipv6;
        const char* reason;
        const char* expiry_reason{nullptr};
    };

    template <class Probe>
    Choice choose(bool prefer_ipv6, bool has_ipv4, bool has_ipv6, Probe probe, Clock::time_point now = Clock::now()) {
        if (!has_ipv4) {
            if (has_ipv6) probe();
            return {true, "server has no A"};
        }
        if (!has_ipv6) return {false, "server has no AAAA"};
        if (!prefer_ipv6) return {false, "prefer_ipv6=false"};
        const char* expiry_reason = nullptr;
        if (ipv4_sticky()) {
            if (now - m_sticky_since < kFallbackDuration) return {false, "sticky IPv4 fallback"};
            reset_fallback();
            expiry_reason = "IPv4 fallback expired after 600 s, retrying IPv6";
        }
        if (!probe()) return {false, "no local IPv6 route", expiry_reason};
        return {true, "prefer_ipv6", expiry_reason};
    }

    template <class Protocol> struct Servers {
        std::optional<typename Protocol::endpoint> first, alternate;
        const char* reason;
    };

    template <class Protocol>
    Servers<Protocol> select(boost::asio::io_context& io, bool prefer_ipv6,
                            const boost::asio::ip::basic_resolver_results<Protocol>& results) {
        std::optional<typename Protocol::endpoint> ipv4, ipv6;
        for (const auto& entry : results) {
            const auto ep = entry.endpoint();
            if (ep.address().is_v4()) {
                if (!ipv4) ipv4 = ep;
            } else if (!ipv6 && !ep.address().to_v6().is_v4_mapped()) {
                ipv6 = ep;
            }
        }
        auto candidate = ipv6;
        const auto choice = choose(prefer_ipv6, ipv4.has_value(), ipv6.has_value(), [&] {
            for (const auto& entry : results) {
                const auto ep = entry.endpoint();
                if (ep.address().is_v6() && !ep.address().to_v6().is_v4_mapped() &&
                    has_ipv6_route(io, {ep.address(), ep.port()})) {
                    candidate = ep;
                    return true;
                }
            }
            return false;
        });
        if (choice.expiry_reason) log_expiry(choice.expiry_reason);
        return choice.ipv6 ? Servers<Protocol>{candidate, ipv4, choice.reason}
                           : Servers<Protocol>{ipv4, ipv6, choice.reason};
    }

    enum class Failure { counted, fallback, already_sticky };
    Failure record_ipv6_failure();
    Failure ipv6_failed(Clock::time_point now = Clock::now()) {
        if (ipv4_sticky()) return Failure::already_sticky;
        if (++m_failures != kLimit) return Failure::counted;
        m_sticky_since = now;
        return Failure::fallback;
    }

    void ipv6_succeeded() {
        if (!ipv4_sticky()) m_failures = 0;
    }

    bool ipv4_sticky() const { return m_failures == kLimit; }
    void record_ipv4_failure();
    const char* ipv4_failed() {
        if (!ipv4_sticky() || ++m_ipv4_failures != kLimit) return nullptr;
        reset_fallback();
        return "IPv4 failed 3 times while in IPv4 fallback, retrying IPv6";
    }
    void ipv4_succeeded() { m_ipv4_failures = 0; }

  private:
    static void log_expiry(const char* reason);
    void reset_fallback() {
        m_failures = 0;
        m_ipv4_failures = 0;
    }

    static constexpr unsigned kLimit = 3;
    // IPv6 can recover; a client restart used to be the only way to probe it again.
    static constexpr auto kFallbackDuration = std::chrono::minutes(10);
    Clock::time_point m_sticky_since{};
    unsigned m_failures{0};
    unsigned m_ipv4_failures{0};
};

#endif
