// audit_handler.h - builtin:audit, paid opaque-handle decryption audit L2.
//
// Mounts /ces/audit/1 on CesPlex (optional per server via [cesplex_mounts]).
// Exposes two signed verbs:
//   CAPS (1): returns JSON with capabilities, rates, limits, and caller balance.
//   RUN  (2): runs a hermetic LuaJIT opaque-handle DSL script that reads public
//             monitored files, runs bounded C++ transforms, and submits the
//             reconstructed artifact for Stage-0 and optional Stage-2 LLM
//             self-preservation review.
//
// It has no rules and no model of its own. The Stage-0 rules and a model come from
// the CES_AGENT ContentMonitor. A model can also come from a mounted builtin:think
// (CES_THINK build). With neither, both verbs answer CES_ERROR_DISABLED and cost
// nothing (canCheck).

#pragma once

#include <ces/cesplex/mux.h>
#include <ces/keys.h>
#include <ces/l2/audit_dsl.h>

#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace ces {

class CesServer;

struct AuditStage0Rule {
  std::string id;
  // "sha256_block" | "keyword_flag" | "mime_flag"
  std::string kind;
  std::string pattern;
  std::string category = "policy";
  uint32_t score = 850;
  std::string reason;
};

struct AuditLlmRequest {
  std::string policyText;
  std::string promptText;
  std::string dagSummary;
  std::vector<AuditSourceRef> sources;
  ces::Bytes artifact;
  std::string fileKind;
  bool isImage = false;
};

struct AuditLlmResult {
  bool ok = false;
  // True when the LLM actually executed billable inference (e.g. returned text
  // that failed JSON parsing); false on pre-work/backend failures eligible for
  // refund.
  bool workDone = false;
  std::string error;
  uint32_t score = 0;
  std::string category = "clean";
  std::string reason;
  bool genuineExtraction = true;
  std::vector<std::string> culpritFiles;
};

// Pure helper exposed for unit testing.
bool parseAuditLlmVerdict(const std::string& reply, AuditLlmResult& out);

using AuditLlmFn = std::function<AuditLlmResult(const AuditLlmRequest&)>;

class AuditHandler : public CesPlexHandler {
 public:
  explicit AuditHandler(CesServer* server);
  ~AuditHandler() override;

  AuditHandler(const AuditHandler&) = delete;
  AuditHandler& operator=(const AuditHandler&) = delete;

  void serve(std::shared_ptr<minx::RudpStream> stream,
             BoundChannelContext bound) override;

  // CES_QUERY_BUILTIN_INFO: capabilities and fee schedule.
  void cesplexInfo(
      std::vector<std::pair<std::string, std::string>>& out) override;

  // Stop accepting new runs and join all worker threads in flight.
  void stop();

  // Capability introspection derived from compile flags, mounted builtins,
  // and AuditConfig fat-struct settings.
  AuditCapabilities capabilities() const;
  // True when the server has Stage-0 rules or a model to check a file with. The
  // agent of the config attaches after the start, so each request asks again.
  bool canCheck() const;
  AuditRates rates() const;
  AuditLimits limits() const;
  std::string buildCapsJson(const minx::Hash& caller) const;

  // Add a built-in Stage-0 rule (works LLM-free and without CES_AGENT).
  void addStage0Rule(AuditStage0Rule rule);

  // Called when the operator Releases a quarantined file in WebAdmin: clears
  // matching auto-added audit_flag_* rules and records a local sha256_allow. The
  // file has a mark of its own (FileHandler::isReleased). The hash is for its copies,
  // and with no agent the server forgets it at a restart.
  void onOperatorRelease(const std::string& path);

  // Run one Lua audit DSL script directly for `payer` (used by RUN verb and
  // unit tests).
  AuditDslRunResult runScript(const minx::Hash& payer,
                              const std::string& script);

  // Test hook: inject a deterministic mock LLM evaluator (no network/API).
  void _testSetLlmFn(AuditLlmFn fn);
  // Test hook: clear the in-memory review cache.
  void _testClearCache();
  // Test hook: move the clock of the time limit of the scripts on.
  void _testAdvanceClock(std::chrono::milliseconds by) { testClockMs_ += by.count(); }

 private:
  struct Job {
    std::thread thread;
    std::atomic<bool> done{false};
  };

  struct CacheEntry {
    std::string key;
    AuditVerdict verdict;
  };

  void reapLocked();
  bool isAllowedZone(const std::string& path) const;
  // `startsWithAKey`: the artifact is the text of a kv store from its start on.
  bool checkStage0(const ces::Bytes& artifact, const std::string& artifactSha,
                   uint32_t scoreThreshold, bool startsWithAKey,
                   std::string& outFileKind,
                   bool& outFlagged, bool& outAllowed, uint32_t& outScore,
                   std::string& outCategory, std::string& outReason,
                   std::string& outMatchKind, bool& outHighEntropyMatch,
                   bool& outAutoAddedRule) const;
  std::string rulesFingerprint() const;
  AuditLlmResult invokeLlm(const AuditLlmRequest& req) const;
  // What one question to the model about `textBytes` bytes costs the caller.
  uint64_t llmPrice(uint64_t textBytes) const;
  std::string effectivePolicyText() const;
  uint32_t applyFlagAction(const AuditSubmission& sub,
                           const std::vector<std::string>& culpritFilter,
                           const std::string& category,
                           const std::string& reason,
                           bool allowAutoBlocklist,
                           bool explicitSha256Block = false);
  bool lookupCache(const std::string& key, AuditVerdict& out);
  void storeCache(const std::string& key, const AuditVerdict& v);
  bool isLocallyReleasedSha256(const std::string& sha256Hex) const;
  // True when a path_prefix_allow rule of the operator covers `path`.
  bool isOperatorAllowedPath(const std::string& path) const;
  bool hasExplicitSha256Block(const std::string& sha256Hex,
                              uint32_t scoreThreshold) const;
  bool addAutoStage0RuleIfUnallowed(AuditStage0Rule rule);

  CesServer* server_ = nullptr;
  std::atomic<bool> stopped_{false};
  std::atomic<uint64_t> rulesVersion_{0};

  mutable std::mutex mu_;
  std::list<std::shared_ptr<Job>> jobs_;
  size_t activeJobs_ = 0;
  mutable std::vector<std::weak_ptr<std::atomic<bool>>> activeCancels_;
  std::vector<AuditStage0Rule> stage0Rules_;
  std::deque<std::string> releasedSha256Order_;
  std::unordered_set<std::string> releasedSha256Allow_;
  AuditLlmFn testLlmFn_;
  std::atomic<int64_t> testClockMs_{0};   // _testAdvanceClock

  std::mutex cacheMu_;
  std::list<CacheEntry> cacheLru_;
  std::unordered_map<std::string, std::list<CacheEntry>::iterator> cacheIdx_;
};

}  // namespace ces
