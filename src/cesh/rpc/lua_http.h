#pragma once

#include <ces/cesplex/bind_client.h>
#include <ces/keys.h>
#include <ces/types.h>

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>

namespace ces::rpc {

struct LuaHttpRequest {
  bool byPid = false;
  uint64_t pid = 0;
  std::string target;
  ces::Bytes request;
  uint64_t maxResponseBytes = 8ull * 1024 * 1024;
  std::chrono::steady_clock::time_point bindDeadline{};
  std::chrono::steady_clock::time_point deadline{};
};

struct LuaHttpResponse {
  bool ok = false;
  bool bindFailed = false;
  BindError bindError = BindError::None;
  uint8_t status = CES_OK;
  std::string code;   // non-empty overrides statusCode(status) (e.g. "TOO_BIG")
  bool preExec = true;
  std::string message;
  ces::Bytes body;
};

// Persistent UDP/RUDP transport for /ces/lua/1 HTTP-over-stream calls.
// Keeps one local UDP socket, Minx, Rudp, and I/O thread pair warm across
// requests; each call opens a fresh RUDP channel, binds /ces/lua/1, runs
// ATTACH / ATTACH_BY_NAME, streams request/response bytes, and closes the
// channel cleanly.
class LuaHttpClient {
public:
  LuaHttpClient();
  ~LuaHttpClient();
  LuaHttpClient(const LuaHttpClient&) = delete;
  LuaHttpClient& operator=(const LuaHttpClient&) = delete;

  // Resolve host:rpcPort and bring up the local UDP/RUDP stack if not already
  // running (or retarget peer if host/rpcPort changed). Returns empty string on
  // success or an error message on failure.
  std::string ensureStarted(const std::string& host, uint16_t rpcPort);

  // Stop I/O threads and close the local UDP socket cleanly. Safe to call more
  // than once.
  void close();

  // Execute one request/response exchange on a fresh /ces/lua/1 RUDP channel.
  LuaHttpResponse exchange(const KeyPair& signer,
                           const std::optional<minx::Hash>& expectedServerKey,
                           const LuaHttpRequest& req);

private:
  class Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace ces::rpc
