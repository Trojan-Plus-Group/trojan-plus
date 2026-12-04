#ifndef QUIC_ADDRESS_PREFERENCE_H
#define QUIC_ADDRESS_PREFERENCE_H

#include <boost/asio/ip/address_v6.hpp>

inline bool usable_ipv6_source(const boost::asio::ip::address_v6& source) {
    return (source.to_bytes()[0] & 0xe0) == 0x20;
}

class QuicAddressPreference {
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

    enum class Failure { counted, fallback, already_sticky };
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
