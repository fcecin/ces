#include <ces/util/resolver.h>

#include <ces/client.h>

#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>

#include <chrono>
#include <mutex>
#include <stdexcept>
#include <unordered_map>
#include <utility>

namespace ces {

namespace {

// Split "host:port" on the LAST ':' so unbracketed IPv6 literals with
// embedded colons are handled as the caller intends when they omit
// brackets. doResolve takes the brackets off a bracketed one ("[::1]:80").
std::pair<std::string, std::string> splitHostPort(const std::string& hp) {
  auto pos = hp.find_last_of(':');
  if (pos == std::string::npos)
    throw std::runtime_error("Bad server format (expected host:port)");
  return {hp.substr(0, pos), hp.substr(pos + 1)};
}

// Thin wrapper around a one-shot asio resolver. Throws on empty result.
template <typename AsioResolver>
auto doResolve(const std::string& host, const std::string& port) {
  boost::asio::io_context ioc;
  AsioResolver res(ioc);
  auto results = res.resolve(Resolver::unbracket(host), port);
  if (results.empty())
    throw std::runtime_error("Host unresolved: " + host + ":" + port);
  return results;
}

// The results of probe(), by input string. The same string gives the same
// Probe, so DNS and the TCP connect test run once for all callers.
// Probe::connect drops an entry when nobody answers there.
std::mutex cacheMutex;
std::unordered_map<std::string, Resolver::Probe> cache;

} // namespace

boost::asio::ip::udp::endpoint
Resolver::resolveUdp(const std::string& hostPort) {
  auto [host, port] = splitHostPort(hostPort);
  return *doResolve<boost::asio::ip::udp::resolver>(host, port).begin();
}

boost::asio::ip::udp::endpoint
Resolver::resolveUdp(const std::string& host, uint16_t port) {
  return *doResolve<boost::asio::ip::udp::resolver>(
           host, std::to_string(port)).begin();
}

void Resolver::resolveUdpAsync(
  boost::asio::io_context& ioc, const std::string& hostPort,
  std::function<void(std::optional<boost::asio::ip::udp::endpoint>)> done) {
  using udp = boost::asio::ip::udp;
  const auto pos = hostPort.find_last_of(':');
  if (pos == std::string::npos) {
    boost::asio::post(ioc, [done = std::move(done)] { done(std::nullopt); });
    return;
  }
  auto res = std::make_shared<udp::resolver>(ioc);
  res->async_resolve(
    unbracket(hostPort.substr(0, pos)), hostPort.substr(pos + 1),
    [res, done = std::move(done)](const boost::system::error_code& ec,
                                  udp::resolver::results_type found) {
      if (ec || found.empty()) done(std::nullopt);
      else done(found.begin()->endpoint());
    });
}

boost::asio::ip::tcp::endpoint
Resolver::resolveTcp(const std::string& hostPort) {
  auto [host, port] = splitHostPort(hostPort);
  return doResolve<boost::asio::ip::tcp::resolver>(host, port)
    .begin()->endpoint();
}

boost::asio::ip::tcp::endpoint
Resolver::resolveTcp(const std::string& host, uint16_t port) {
  return doResolve<boost::asio::ip::tcp::resolver>(
           host, std::to_string(port)).begin()->endpoint();
}

boost::asio::ip::address Resolver::parseIp(const std::string& ip) {
  return boost::asio::ip::make_address(ip);
}

boost::asio::ip::address
Resolver::parseIp(const std::string& ip, boost::system::error_code& ec) {
  return boost::asio::ip::make_address(ip, ec);
}

boost::asio::ip::address
Resolver::unmapV4(const boost::asio::ip::address& a) {
  if (a.is_v6() && a.to_v6().is_v4_mapped())
    return boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped,
                                            a.to_v6());
  return a;
}

std::string Resolver::unbracket(const std::string& host) {
  if (host.size() > 2 && host.front() == '[' && host.back() == ']')
    return host.substr(1, host.size() - 2);
  return host;
}

bool Resolver::isHostPort(const std::string& hp) {
  constexpr size_t kMaxHostPort = 300;
  if (hp.size() > kMaxHostPort) return false;
  auto pos = hp.find_last_of(':');
  if (pos == std::string::npos || pos == 0 || pos + 1 == hp.size() ||
      hp.size() - pos - 1 > 5)
    return false;
  uint32_t port = 0;
  for (size_t i = pos + 1; i < hp.size(); ++i) {
    if (hp[i] < '0' || hp[i] > '9') return false;
    port = port * 10 + static_cast<uint32_t>(hp[i] - '0');
  }
  if (port == 0 || port > 65535) return false;
  for (size_t i = 0; i < pos; ++i) {
    const unsigned char c = static_cast<unsigned char>(hp[i]);
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '.' || c == '-' ||
                    c == '_' || c == ':' || c == '[' || c == ']' || c == '%';
    if (!ok) return false;
  }
  return true;
}

std::string Resolver::fillHost(const std::string& advertised,
                               const boost::asio::ip::address& srcIp) {
  auto pos = advertised.find_last_of(':');
  if (pos == std::string::npos)
    return advertised;  // no port at all — malformed, leave untouched
  std::string host = advertised.substr(0, pos);
  std::string port = advertised.substr(pos + 1);
  // A bracketed IPv6 host ("[..]") still counts as a host.
  std::string inner = host;
  if (inner.size() >= 2 && inner.front() == '[' && inner.back() == ']')
    inner = inner.substr(1, inner.size() - 2);
  if (!inner.empty())
    return advertised;  // operator serverName present — intentional, verbatim
  // Host-less (":port"): fill the host from the observed source IP.
  std::string ip = srcIp.to_string();
  const std::string kV4Mapped = "::ffff:";  // unwrap IPv4-mapped IPv6
  if (ip.rfind(kV4Mapped, 0) == 0)
    ip = ip.substr(kV4Mapped.size());
  if (ip.find(':') != std::string::npos)
    ip = "[" + ip + "]";  // bracket a bare IPv6 literal
  return ip + ":" + port;
}

std::string Resolver::fillPort(const std::string& address, uint16_t port) {
  // The colons inside "[2001:db8::5]" start no port. npos + 1 is 0.
  if (address.find(':', address.rfind(']') + 1) != std::string::npos)
    return address;
  return address + ":" + std::to_string(port);
}

std::unique_ptr<CesClient>
Resolver::Probe::makeClient(bool useDataset) const {
  if (isTcp)
    return std::make_unique<CesClient>(tcpEp, useDataset);
  return std::make_unique<CesClient>(udpEp, useDataset);
}

bool Resolver::Probe::connect(CesClient& client) const {
  if (client.connect()) return true;
  std::lock_guard lock(cacheMutex);
  cache.erase(hostPort);
  return false;
}

Resolver::Probe Resolver::probe(const std::string& hostPort,
                                 std::function<void(const std::string&)> log,
                                 int proxyAnswerMs) {
  {
    std::lock_guard lock(cacheMutex);
    auto it = cache.find(hostPort);
    if (it != cache.end()) {
      if (log) log("Probe cache hit: " + hostPort + " -> " +
                   (it->second.isTcp ? "TCP" : "UDP"));
      return it->second;
    }
  }

  Probe result;
  result.hostPort = hostPort;

  if (log) log("Probing " + hostPort + " (TCP first, 500ms timeout)...");

  try {
    auto tcpEp = resolveTcp(hostPort);
    if (log) log("TCP resolve: " + tcpEp.address().to_string() + ":" +
                 std::to_string(tcpEp.port()));

    boost::asio::io_context ioc;
    boost::asio::ip::tcp::socket sock(ioc);
    boost::asio::steady_timer timer(ioc);
    timer.expires_after(std::chrono::milliseconds(500));

    bool connected = false;
    bool timed_out = false;
    boost::system::error_code connectEc;

    sock.async_connect(tcpEp, [&](boost::system::error_code ec) {
      connectEc = ec;
      connected = !ec;
      timer.cancel();   // a refusal is an answer too
    });

    timer.async_wait([&](boost::system::error_code ec) {
      if (!ec) {
        timed_out = true;
        boost::system::error_code closeEc;
        sock.close(closeEc);
      }
    });

    ioc.run();

    if (connected && !timed_out) {
      boost::system::error_code ec;
      sock.shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
      sock.close(ec);
      CesClient proxy(tcpEp, false);
      proxy.setTries(1);
      proxy.setRetryIntervalMs(proxyAnswerMs);
      if (proxy.start() && proxy.connect()) {
        result.isTcp = true;
        result.tcpEp = tcpEp;
        if (log) log("Probe result: TCP (proxy detected)");
        {
          std::lock_guard lock(cacheMutex);
          cache[hostPort] = result;
        }
        return result;
      }
      if (log) log("TCP probe: no proxy answers there");
    } else if (log) {
      if (timed_out) log("TCP probe: timed out");
      else log("TCP probe: failed (" + connectEc.message() + ")");
    }
  } catch (std::exception& e) {
    if (log) log("TCP probe exception: " + std::string(e.what()));
  }

  // Fall back to UDP.
  result.udpEp = resolveUdp(hostPort);
  result.isTcp = false;
  if (log) log("Probe result: UDP (direct)");
  {
    std::lock_guard lock(cacheMutex);
    cache[hostPort] = result;
  }
  return result;
}

} // namespace ces
