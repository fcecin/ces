// A small raw-TCP HTTP client for the tests of the WebAdmin dashboard. One
// request for each connection, to 127.0.0.1.

#pragma once

#include <boost/asio.hpp>

#include <cctype>
#include <climits>
#include <cstdint>
#include <cstdlib>
#include <initializer_list>
#include <string>
#include <utility>

namespace ces::testhttp {

struct HttpResp {
  int status = 0;
  std::string body;
  std::string raw;
};

inline std::string urlEncode(const std::string& s) {
  static const char* hex = "0123456789ABCDEF";
  std::string o;
  for (unsigned char c : s) {
    if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~')
      o += static_cast<char>(c);
    else { o += '%'; o += hex[c >> 4]; o += hex[c & 0xF]; }
  }
  return o;
}

inline std::string form(
    std::initializer_list<std::pair<std::string, std::string>> kv) {
  std::string o;
  bool first = true;
  for (auto& [k, v] : kv) {
    if (!first) o += '&';
    first = false;
    o += urlEncode(k) + "=" + urlEncode(v);
  }
  return o;
}

inline HttpResp httpReq(uint16_t port, const std::string& method,
                 const std::string& target, const std::string& body = "",
                 const std::string& host = "localhost",
                 const std::string& extraHeaders = "") {
  boost::asio::io_context io;
  boost::asio::ip::tcp::socket sock(io);
  sock.connect({boost::asio::ip::make_address("127.0.0.1"), port});
  std::string req = method + " " + target + " HTTP/1.1\r\nHost: " + host +
    "\r\nConnection: close\r\n" + extraHeaders;
  if (method == "POST") {
    req += "Content-Type: application/x-www-form-urlencoded\r\n";
    req += "Content-Length: " + std::to_string(body.size()) + "\r\n";
  }
  req += "\r\n" + body;
  boost::asio::write(sock, boost::asio::buffer(req));
  std::string resp;
  char buf[4096];
  boost::system::error_code ec;
  for (;;) {
    size_t n = sock.read_some(boost::asio::buffer(buf), ec);
    if (n) resp.append(buf, n);
    if (ec) break;
  }
  HttpResp r;
  r.raw = resp;
  if (resp.size() >= 12) r.status = std::atoi(resp.substr(9, 3).c_str());
  auto h = resp.find("\r\n\r\n");
  r.body = (h == std::string::npos) ? "" : resp.substr(h + 4);
  return r;
}

inline bool has(const std::string& body, const std::string& needle) {
  return body.find(needle) != std::string::npos;
}

// Extract the integer following "key": in a flat JSON object.
inline long long jnum(const std::string& body, const std::string& key) {
  auto p = body.find("\"" + key + "\":");
  if (p == std::string::npos) return LLONG_MIN;
  return std::atoll(body.c_str() + p + key.size() + 3);
}

}  // namespace ces::testhttp
