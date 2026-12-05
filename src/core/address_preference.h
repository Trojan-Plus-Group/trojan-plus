#ifndef ADDRESS_PREFERENCE_H
#define ADDRESS_PREFERENCE_H

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address_v6.hpp>
#include <boost/asio/ip/basic_resolver_results.hpp>
#include <boost/asio/ip/udp.hpp>
#include <optional>

bool has_ipv6_route(boost::asio::io_context& io, const boost::asio::ip::udp::endpoint& peer);

inline bool usable_ipv6_source(const boost::asio::ip::address_v6& source) {
    return (source.to_bytes()[0] & 0xe0) == 0x20;
}

class AddressPreference {
  public:
    struct Choice {
        bool ipv6;
        const char* reason;
    };

    template <class Probe>
    Choice choose(bool prefer_ipv6, bool has_ipv4, bool has_ipv6, Probe probe) const {
        if (!has_ipv4) {
            if (has_ipv6) probe();
            return {true, "server has no A"};
        }
        if (!has_ipv6) return {false, "server has no AAAA"};
        if (!prefer_ipv6) return {false, "prefer_ipv6=false"};
        if (m_failures == kLimit) return {false, "sticky IPv4 fallback"};
        if (!probe()) return {false, "no local IPv6 route"};
        return {true, "prefer_ipv6"};
    }

    template <class Protocol> struct Servers {
        std::optional<typename Protocol::endpoint> first, alternate;
        const char* reason;
    };

    template <class Protocol>
    Servers<Protocol> select(boost::asio::io_context& io, bool prefer_ipv6,
                            const boost::asio::ip::basic_resolver_results<Protocol>& results) const {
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
        return choice.ipv6 ? Servers<Protocol>{candidate, ipv4, choice.reason}
                           : Servers<Protocol>{ipv4, ipv6, choice.reason};
    }

    enum class Failure { counted, fallback, already_sticky };
    Failure record_ipv6_failure();
    Failure ipv6_failed() {
        if (m_failures == kLimit) return Failure::already_sticky;
        return ++m_failures == kLimit ? Failure::fallback : Failure::counted;
    }

    // Once sticky, keep preferring IPv4 until this Service run ends.
    void ipv6_succeeded() {
        if (m_failures < kLimit) m_failures = 0;
    }

  private:
    static constexpr unsigned kLimit = 3;
    unsigned m_failures{0};
};

#endif
