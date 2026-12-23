#pragma once

// Resolver — centralized text-to-endpoint conversion.
//
// Every place in CES that turns a string (DNS name, IP, "host:port") into a
// boost::asio endpoint goes through here, so IPv6 / bracketed-host / port-name
// quirks live in one code path. Callers should not use
// boost::asio::ip::{udp,tcp}::resolver or make_address directly.

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/system/error_code.hpp>

namespace ces {

class CesClient;

class Resolver {
public:
  // DNS-capable resolution of "host:port" to a UDP endpoint. The split
  // happens on the LAST ':' so unbracketed IPv6 addresses don't mis-parse
  // as long as the caller uses the accepted convention (see splitHostPort
  // in the implementation). Throws on empty resolver result or bad format.
  static boost::asio::ip::udp::endpoint resolveUdp(const std::string& hostPort);

  // Separate-args variant. Same semantics minus the split.
  static boost::asio::ip::udp::endpoint resolveUdp(const std::string& host,
                                                    uint16_t port);

  // The same with the lookup off the caller's thread. `done` runs on `ioc`,
  // with nothing when `hostPort` does not resolve.
  static void resolveUdpAsync(
    boost::asio::io_context& ioc, const std::string& hostPort,
    std::function<void(std::optional<boost::asio::ip::udp::endpoint>)> done);

  // TCP counterparts of the above.
  static boost::asio::ip::tcp::endpoint resolveTcp(const std::string& hostPort);
  static boost::asio::ip::tcp::endpoint resolveTcp(const std::string& host,
                                                    uint16_t port);

  // Parse a numeric IP (no DNS). Throws on invalid.
  static boost::asio::ip::address parseIp(const std::string& ip);
  // Non-throwing variant for hot paths that want to handle the failure.
  static boost::asio::ip::address parseIp(const std::string& ip,
                                           boost::system::error_code& ec);
  // The plain v4 form of a v4-mapped v6 address (::ffff:a.b.c.d); any other
  // address unchanged. A dual-stack socket reports v4 senders v4-mapped.
  static boost::asio::ip::address unmapV4(const boost::asio::ip::address& a);

  // "[::1]" gives "::1", because the system resolver takes no brackets. Any
  // other host is unchanged.
  static std::string unbracket(const std::string& host);

  // True if `hp` is "host:port": a host of DNS-name, IPv4 or bracketed IPv6
  // characters and a decimal port in 1..65535.
  static bool isHostPort(const std::string& hp);

  // Give an advertised peer address a routable host. A node with no serverName
  // can't name its own external address, so it advertises only its listen port
  // (":<port>"); the routable host then comes from the packet we received from
  // it (srcIp) — routable by definition, since it just reached us — while the
  // listen port stays the advertised one (the packet's source port is ephemeral
  // and useless). If `advertised` already carries a host (an operator-set
  // serverName: a DNS name or IP literal), it is the intentional external
  // address and is returned unchanged. IPv4-mapped IPv6 sources are unwrapped
  // and bare IPv6 hosts are bracketed so the result re-parses as host:port.
  static std::string fillHost(const std::string& advertised,
                              const boost::asio::ip::address& srcIp);

  // `address`, with `port` when it has none. A server completes the address that it
  // tells its peers in this way. An empty one gives ":<port>", for fillHost.
  static std::string fillPort(const std::string& address, uint16_t port);

  // Result of probe(): auto-detected TCP-vs-UDP with pre-resolved endpoints.
  struct Probe {
    std::string hostPort;
    bool isTcp = false;
    boost::asio::ip::udp::endpoint udpEp;
    boost::asio::ip::tcp::endpoint tcpEp;

    // Create a CesClient using the detected transport. Defined inline in
    // the .cpp (forward declaration of CesClient at the top of this header
    // keeps us from pulling client.h transitively everywhere).
    std::unique_ptr<CesClient> makeClient(bool useDataset = false) const;

    // client.connect(). When nobody answers, the next probe() of this address
    // looks again, because this result can be old or wrong.
    bool connect(CesClient& client) const;
  };

  // Try TCP connect first with a short timeout; fall back to UDP on
  // refusal / timeout, and when no proxy answers there in `proxyAnswerMs`: another
  // program can have the TCP port with that number. Results are cached per input
  // string until Probe::connect finds nobody there. Optional log callback for
  // diagnostics.
  static Probe probe(const std::string& hostPort,
                     std::function<void(const std::string&)> log = nullptr,
                     int proxyAnswerMs = 3000);
};

} // namespace ces
