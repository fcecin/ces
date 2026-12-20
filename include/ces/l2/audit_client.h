// audit_client.h - blocking wire client for builtin:audit (/ces/audit/1).
//
// Portable client (built even under CES_CLIENT_ONLY with no LuaJIT or server
// dependencies). Two verbs:
//   caps(): fetch server capabilities, rates, limits, and caller balance JSON.
//   run():  submit a Lua opaque-handle audit DSL script and receive the signed
//           verdict JSON.

#pragma once

#include <ces/buffer.h>
#include <ces/keys.h>
#include <ces/types.h>

#include <cstdint>
#include <memory>
#include <string>

namespace ces {

class CesPlexChannel;

struct AuditRunReply {
  bool ok = false;
  std::string error;
  bool submitted = false;
  uint8_t innerStatus = CES_OK;
  std::string verdict;
  std::string action;
  std::string stage;
  bool cached = false;
  uint64_t charged = 0;
  uint32_t filesActed = 0;
  std::string detail;
  std::string rawJson;
};

class CesAuditClient {
 public:
  CesAuditClient();
  ~CesAuditClient();

  CesAuditClient(const CesAuditClient&) = delete;
  CesAuditClient& operator=(const CesAuditClient&) = delete;

  uint8_t connect(const std::string& host, uint16_t rpcPort,
                  const KeyPair& signerKey);
  void attach(CesPlexChannel& channel);
  void disconnect();
  void setServerPubkey(const minx::Hash& pk);

  // CAPS: returns the server's capabilities, rates, limits, and caller balance
  // as a signed JSON object.
  uint8_t caps(std::string& outJson);

  // RUN: submits `script` (UTF-8 Lua DSL text) over /ces/audit/1. Returns
  // CES_OK when the server responded with a verdict payload (check outReply.ok
  // and outReply.verdict), or a CES error status (e.g. INSUFFICIENT_BALANCE).
  uint8_t run(const std::string& script, AuditRunReply& outReply);

  class Impl;

 private:
  std::unique_ptr<Impl> impl_;
};

}  // namespace ces
