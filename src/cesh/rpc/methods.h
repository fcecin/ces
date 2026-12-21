// The methods of `cesh rpc` that use a server. The control methods (version,
// wallet_info, close_sessions, shutdown) are in command.cpp.

#pragma once

#include "rpc/session.h"

#include <boost/json.hpp>

#include <atomic>
#include <cstdint>
#include <set>
#include <string>
#include <vector>

namespace ces::rpc {

// The "params" of a request. A get of a wrong type throws BAD_PARAMS, and done()
// throws it for a name that no get asked for, so a misspelled name is never
// ignored. A method reads all its params before it sends anything.
class Params {
public:
  explicit Params(boost::json::object o) : o_(std::move(o)) {}

  bool has(const char* name) const { return find(name) != nullptr; }
  std::string str(const char* name);                       // required, not empty
  std::string str(const char* name, const std::string& def);
  uint64_t num(const char* name);                          // required
  uint64_t num(const char* name, uint64_t def, uint64_t max = UINT64_MAX);
  bool flag(const char* name, bool def);
  // Bytes as UTF-8 text in `text`, or as base64 in `b64`. Not both.
  ces::Bytes bytes(const char* text, const char* b64);
  void done() const;

private:
  const boost::json::value* find(const char* name) const;
  boost::json::object o_;
  mutable std::set<std::string> used_;
};

struct Method {
  const char* name;
  boost::json::object (*run)(Session&, Params&);
  bool signs;                 // it needs "wallet"
  uint32_t timeoutMs;         // the default of "timeout_ms"
};

const std::vector<Method>& methods();
const Method* findMethod(std::string_view name);

// Set at the end of the program: mining stops, and gives what it has.
extern std::atomic<bool> stopMining;

std::string base64(const ces::Bytes& data);

// `s` with a replacement character for each byte that is not UTF-8, because a
// server can send names in any bytes, and JSON is UTF-8.
std::string validUtf8(const std::string& s);
bool isUtf8(std::string_view s);

}  // namespace ces::rpc
