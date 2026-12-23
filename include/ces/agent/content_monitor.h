#pragma once

#include <ces/agent/budget.h>
#include <ces/agent/media_extractors.h>
#include <ces/agent/stage0_filter.h>
#include <ces/buffer.h>
#include <ces/l2/file_handler.h>

#include <boost/json.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <vector>

namespace ces {
class CesServer;
class ThinkBackend;
}

namespace ces::agent {

struct ThinkCallResult {
  bool ok = false;
  bool workDone = false;
  std::string error;
  std::string content;
  boost::json::array toolCalls;
  std::string finishReason;
  uint64_t promptTokens = 0;
  uint64_t cachedTokens = 0;
  uint64_t outputTokens = 0;
};

// Abstract backend for ContentMonitor: production owns its own independent
// ThinkHttpsBackend instance and reads/quarantines files directly via CesServer;
// unit tests inject a lightweight deterministic fake.
class AgentBackend {
 public:
  virtual ~AgentBackend() = default;

  virtual ThinkCallResult think(const std::string& chatJson, uint32_t maxOut) = 0;
  virtual ThinkCallResult thinkUnbudgeted(
      const std::string& chatJson, uint32_t maxOut,
      std::shared_ptr<std::atomic<bool>> /*cancelFlag*/ = nullptr) {
    return think(chatJson, maxOut);
  }
  virtual void notifyStop() {}
  virtual bool hasBackend() const = 0;
  virtual std::string serverName() const = 0;
  virtual std::string modelName() const = 0;
  virtual std::string baseUrl() const = 0;

  virtual bool fileList(const std::vector<std::string>& zones,
                        bool onlyQuarantined,
                        std::vector<AdminFileInfo>& out) = 0;
  virtual bool fileRead(const std::string& name, uint64_t maxBytes,
                        ces::Bytes& outData, uint64_t& outTotalSize,
                        std::string& outSha256Hex, uint8_t& outFileType) = 0;
  virtual bool fileQuarantine(const std::string& name,
                              const std::string& reason,
                              const std::string& category) = 0;
  virtual bool fileDelete(const std::string& name) = 0;
  // The same two, for a verdict. The file must still have the bytes with this hash
  // (empty: a store, or a file that is too large for one). A release by the operator
  // that the check did not know (`released`) stops them. The default is for a backend
  // whose files do not change.
  virtual bool fileQuarantineIfSame(const std::string& name,
                                    const std::string& /*sha256Hex*/,
                                    bool /*released*/,
                                    const std::string& reason,
                                    const std::string& category) {
    return fileQuarantine(name, reason, category);
  }
  virtual bool fileDeleteIfSame(const std::string& name,
                                const std::string& /*sha256Hex*/,
                                bool /*released*/) {
    return fileDelete(name);
  }
  // FileHandler::adminReadStore and FileHandler::adminEraseEntry. The default is for a
  // backend that knows no entries. Then a bad store goes as a whole.
  virtual bool storeRead(const std::string& /*name*/, const ces::Bytes& /*from*/,
                         std::vector<StoreEntry>& /*out*/, ces::Bytes& /*next*/) {
    return false;
  }
  virtual bool storeErase(const std::string& /*name*/,
                          const StoreEntry& /*entry*/) {
    return false;
  }
  // FileHandler::isReleased and FileHandler::markChecked.
  virtual bool fileReleased(const std::string& /*name*/) { return false; }
  virtual void fileMarkChecked(const std::string& /*name*/,
                               std::function<bool()> /*unchanged*/) {}
};

struct ContentMonitorConfig {
  std::string action = "quarantine";  // report | quarantine | delete
  std::vector<std::string> zones = {"/h/", "/f/", "/p/", "/c/", "/k/"};
  uint64_t dailyTokenBudget = 2'000'000;
  uint32_t maxScanBytes = 262'144;
  uint32_t chunkBytes = 32'768;
  uint32_t scoreThreshold = 700;
  bool visionEnabled = true;
  std::string baseUrl;                // independent OpenAI-format API URL (empty = Stage-0 only)
  std::string model;                  // model name for the agent's backend
  std::string apiKeyFile;             // optional for loopback http://
  bool reasoning = false;             // default off for fast JSON verdicts
  std::string reasoningEffort;        // optional OpenAI/Gemini reasoning_effort
  uint32_t timeoutSecs = 300;         // per-call HTTP timeout
  std::string workDir;                // persistent POLICY.md / rules.json / budget.toml / audit.jsonl
};

struct ClassifierVerdict {
  bool parsed = false;
  uint32_t score = 0;
  std::string category = "clean";
  std::string reason;
};

struct ScanRecord {
  uint64_t tsSec = 0;
  std::string path;
  std::string sha256;
  std::string fileKind;
  std::string stage;        // stage0 | stage0_av | stage0_archive | cache | stage2* | skip_binary | error
  uint32_t score = 0;
  std::string category;
  std::string actionTaken;  // pass | report | erase | quarantine | delete | skip
  std::string reason;
};

struct ChatMessage {
  uint64_t tsSec = 0;
  std::string role;
  std::string content;
};

// Pure helpers exposed for unit testing.
ClassifierVerdict parseClassifierVerdict(const std::string& replyText);
std::string sanitizeUtf8ForPrompt(const ces::Bytes& bytes);
std::string truncateUtf8(std::string_view s, size_t maxBytes);
std::string buildDefaultPolicy(const ContentMonitorConfig& cfg,
                               const std::string& serverName = {});

// In-process content-moderation worker with strict Data-Plane (tool-less
// classifier) vs Control-Plane (operator chat with policy/rule tools) isolation.
class ContentMonitor {
 public:
  // Production constructor attached directly to a live CesServer.
  explicit ContentMonitor(CesServer& server);
  // Test constructor with an injected fake backend.
  ContentMonitor(ContentMonitorConfig cfg, AgentBackend& backend);
  ~ContentMonitor();

  void start();
  // Signal cancellation of in-flight LLM calls and wake the worker early
  // (non-blocking; call before stopping WebAdmin so chat handlers unwind).
  void requestStop();
  void stop();

  void setChangeCallback(std::function<void()> cb);

  // Add/refresh one path in the deduplicated pending audit bag with a short
  // write debounce (capped so continuous trickle writes cannot starve auditing).
  // A path that was checked a moment ago rests first (see PendingScan).
  void enqueueFile(const std::string& path, uint32_t debounceMs);
  // Scan one file synchronously (used by worker thread & unit tests).
  ScanRecord scanFileNow(const std::string& path);
  // "Scan now": add every non-quarantined file in configured zones to the pending
  // bag. A restart goes on with the files that this did not reach.
  size_t enqueueBacklog() { return enqueueStored(/*scanNow=*/true); }
  // Number of deduplicated files whose content waits for a check.
  size_t pendingCount() const;
  // Called when an operator releases a quarantined file so it isn't
  // immediately re-quarantined on future scans.
  void onOperatorRelease(const std::string& path);
  // Persist an operator Release SHA-256 allowlist directly (used by
  // builtin:audit when releasing a file outside [agent] zones so rules.json
  // persistence, activity logging, and dashboard push stay consistent).
  void allowOperatorReleasedSha256(const std::string& sha256Hex,
                                   const std::string& pathLabel);
  // Add a block rule of builtin:audit and save rules.json, so that the block holds
  // after a restart. False when the hash has a rule already.
  bool addAuditBlockRule(Stage0Rule rule, size_t maxAutoRules);

  // Control Plane: operator chat & commands (never ingest untrusted bytes).
  boost::json::object handleChat(const std::string& userMessage);
  boost::json::object handleCommand(const std::string& cmd,
                                    const std::string& arg);

  // JSON view for WebAdmin GET /api/agent and WebSocket pushes.
  std::string buildDashboardJson() const;
  boost::json::object stateJson() const;

  Stage0Filter& stage0() { return stage0_; }
  AgentBudgetTracker& budget() { return *budget_; }
  const ToolCapabilities& tools() const { return tools_; }
  bool hasLlmBackend() const { return backend_ && backend_->hasBackend(); }
  // Run a single raw OpenAI-format chat classification through this monitor's
  // backend (used by builtin:audit when CES_AGENT is active). Paid external
  // audit calls default to chargeOperatorBudget=false so they do not exhaust
  // the operator's background dailyTokenBudget.
  ThinkCallResult classifyRawChat(
      const std::string& chatJson, uint32_t maxOut,
      bool chargeOperatorBudget = false,
      std::shared_ptr<std::atomic<bool>> cancelFlag = nullptr);
  void _testSetTools(ToolCapabilities t) { tools_ = std::move(t); }
  void _testSetThinkBackend(std::shared_ptr<ThinkBackend> backend);
  // Test hook, before start(): the debounce of a write in the file store.
  void _testSetDebounce(uint32_t ms) { debounceMs_ = ms; }
  // Test helper: pop one ready path uniformly at random from the pending bag.
  std::string _testPickNextPending();
  // Test hook: one turn of the worker, on the caller's thread. Gives the path that it
  // checked, or "" when no file is ready.
  std::string _testCheckNext();
  // Test hook: move the clock of the bag on.
  void _testAdvanceClock(std::chrono::seconds by) { testClockSecs_ += by.count(); }
  // Test hook: the worker looked for the files in the store that need a check.
  bool _testStoreListed() const { return storeListed_.load(); }
  std::string _testControlSystemPrompt() const { return buildControlSystemPrompt(); }

 private:
  void initCommon();
  void workerLoop();
  void notifyChanged();

  struct ScanCtx {
    std::string path;
    std::string sha;
    std::string policyText;
    std::string action;
    uint32_t threshold = 700;
    uint32_t chunkBytes = 32768;
    uint32_t maxScanBytes = 262144;
    bool visionEnabled = true;
    uint64_t totalSize = 0;
    bool flat = false;   // a flat file: `sha` is the hash of all its bytes
    bool released = false;   // the operator released the file
  };

  // Per-format Data-Plane scanners (return true if handled; false falls back to text).
  bool scanImage(const ScanCtx& ctx, const Stage0Result& s0,
                 const ces::Bytes& data, ScanRecord& rec);
  bool scanVideo(const ScanCtx& ctx, const Stage0Result& s0,
                 const ces::Bytes& data, ScanRecord& rec);
  bool scanPdf(const ScanCtx& ctx, const ces::Bytes& data, ScanRecord& rec);
  bool scanArchive(const ScanCtx& ctx, const Stage0Result& s0,
                   const ces::Bytes& data, ScanRecord& rec);
  void scanTextPayload(const ScanCtx& ctx, const std::string& fileKind,
                       const std::string& text, ScanRecord& rec);

  // An entry of a store that is bad alone.
  struct BadEntry {
    StoreEntry entry;
    CachedVerdict verdict;
  };
  // Entries of a store for one question to the model. A page of the store has the hash
  // of its text, and its verdict stays in the cache. A part of a page has no hash.
  struct StorePage {
    std::vector<StoreEntry> entries;
    std::string text;
    std::string sha;
  };
  std::vector<BadEntry> entriesThatRulesFlag(
      const ScanCtx& ctx, const std::vector<StoreEntry>& entries) const;
  // Checks a store. The rules see all of it in each check. The model sees the pages that
  // have no verdict, up to maxScanBytes in one check. The store stays in the bag until
  // each page has one. False when the backend knows no entries.
  bool scanStore(ScanCtx& ctx, ScanRecord& rec);
  // Asks the model about pages. A bad page is cut in two until one entry is bad alone,
  // and a refused one until one entry is refused alone. A store that is bad with no such
  // entry goes as a whole. `bad` has the entries that the rules flag, and `worst` is the
  // verdict of the pages that the model saw before.
  void scanPages(const ScanCtx& ctx, std::vector<StorePage> pages,
                 std::vector<BadEntry> bad, CachedVerdict worst, ScanRecord& rec);
  void keepPageVerdict(const std::string& sha, const CachedVerdict& v);
  void eraseEntries(const ScanCtx& ctx, const std::vector<BadEntry>& bad,
                    ScanRecord& rec);

  bool classifyTextPages(const std::string& labelPath,
                         const std::string& fileKind, const std::string& text,
                         const std::string& policyText, uint32_t threshold,
                         uint32_t chunkBytes, uint32_t maxCalls,
                         uint32_t& outScore, std::string& outCategory,
                         std::string& outReason, bool& outComplete,
                         std::string& outError);
  bool classifyVisionImage(const std::string& labelPath,
                           const std::string& fileKind,
                           const ces::Bytes& imgBytes,
                           const std::string& policyText,
                           const std::string& userContext, uint32_t& outScore,
                           std::string& outCategory, std::string& outReason,
                           std::string& outError);

  std::string applyAction(const ScanCtx& ctx, uint32_t score,
                          const std::string& category,
                          const std::string& reason);
  // What to do with a file after a model call failed with `err`.
  enum class Retry : uint8_t {
    kNo,      // the same file fails again, there is no model, or a stop
    kBudget,  // the file waits for its turn at the model
    kLater    // the model does not answer
  };
  Retry retryFor(const std::string& err) const;
  // True when the API of the model refused a text or a picture under its own rules.
  // Then finishScan tells the operator.
  bool noteRefusal(const ThinkCallResult& tr);
  // One call of the model for the scan that runs now.
  ThinkCallResult askModel(const boost::json::object& req);
  // The output limit of a model call. A model that reasons takes its thoughts
  // from the same limit, before the answer.
  uint32_t outputLimit(uint32_t answerTokens) const;
  // A file that waits for its turn is no news, so this logs only the other errors.
  void logModelError(const std::string& msg);
  ScanRecord finishScan(ScanRecord rec);

  void loadPersistentState();
  void saveRulesFile();
  void flushVerdictCache(bool force);
  void savePolicyFile(const std::string& text);
  void logActivity(const std::string& msg);
  void appendAuditLog(const ScanRecord& rec);
  std::string executeControlTool(const std::string& toolName,
                                 const std::string& argsJson);
  std::string buildControlSystemPrompt() const;
  std::string buildRuntimeStatusNote() const;

  CesServer* server_ = nullptr;
  ContentMonitorConfig cfg_;
  std::atomic<bool> stop_{false};
  std::unique_ptr<AgentBudgetTracker> budget_;
  std::unique_ptr<AgentBackend> ownedBackend_;
  std::function<void(std::shared_ptr<ThinkBackend>)> setThinkBackendFn_;
  AgentBackend* backend_ = nullptr;
  Stage0Filter stage0_;
  bool rulesBroken_ = false;   // rules.json does not parse, so nothing writes over it
  ToolCapabilities tools_;
  uint64_t fileHookId_ = 0;
  uint32_t debounceMs_ = 400;   // of a write in the file store

  mutable std::mutex changeMu_;
  std::function<void()> changeCb_;

  mutable std::mutex mu_;
  bool paused_ = false;
  bool scanning_ = false;
  bool budgetExhausted_ = false;
  std::string currentFile_;
  std::string policy_;
  std::string scanPolicy_;   // the policy of the scan that runs now
  uint64_t scannedCount_ = 0;
  uint64_t stage0FilteredCount_ = 0;
  uint64_t llmCallsCount_ = 0;
  uint64_t flaggedCount_ = 0;
  uint64_t quarantinedCount_ = 0;
  uint64_t deletedCount_ = 0;
  std::deque<std::string> activityLog_;
  std::deque<ChatMessage> chatHistory_;

  std::mutex diskMu_;
  std::chrono::steady_clock::time_point lastCacheFlush_{};
  mutable std::mutex queueMu_;
  std::condition_variable queueCv_;
  // A path in the bag. Its content waits for a check, or the path rests after one. The
  // rules, the hashes and the virus scanner cost no tokens, so they see new content
  // after about a minute. The model rests longer: one path gets about a twentieth of
  // the daily budget. The rests are random, so nobody knows the time of a check.
  struct PendingScan {
    using Time = std::chrono::steady_clock::time_point;
    bool changed = false;      // the content has no verdict
    bool asked = false;        // by "Scan now": the pace of the budget does not hold it
    bool needsModel = false;   // the free checks saw this content, the model did not
    Time firstWrite{};         // of a burst of writes
    Time readyAt{};            // the next check
    Time restUntil{};          // no check of the path before
    Time modelAt{};            // no model call for the path before
  };
  // Deduplicated pending audit bag: next ready entry is chosen uniformly at
  // random so an upload burst cannot bury malicious content at the tail.
  std::map<std::string, PendingScan> pendingScans_;
  std::mt19937_64 rng_;
  // Used by the thread that scans, for the scan that runs now, and how many times each
  // waiting file failed.
  Retry retry_ = Retry::kNo;
  uint64_t scanTokens_ = 0;
  bool unclear_ = false;       // no verdict: an unreadable file, or a reply without one
  std::string refused_;        // why the API refused a part, "" = it read all
  std::vector<std::string> pageShas_;   // the pages that got a verdict
  bool seesPictures_ = false;  // the model gave a verdict about a picture
  bool modelAllowed_ = true;   // false: the path or the budget rests
  bool scanAsked_ = false;     // by "Scan now"
  std::map<std::string, uint32_t> retries_;
  std::atomic<bool> storeListed_{false};
  std::atomic<int64_t> testClockSecs_{0};   // _testAdvanceClock
  std::thread workerThread_;

  // One moment of the bag: the time, whether the day has tokens left, and whether
  // they are on the pace of the day.
  struct Moment {
    std::chrono::steady_clock::time_point now;
    bool budget = false;
    bool pace = false;
  };
  std::chrono::steady_clock::time_point bagNow() const {
    return std::chrono::steady_clock::now() + std::chrono::seconds(testClockSecs_.load());
  }
  Moment moment() const { return {bagNow(), budget_->allow(), budget_->onPace()}; }
  static bool isReady(const PendingScan& e, const Moment& m);

  // Put the files of the store that need a check into the bag: all of them for "Scan
  // now", and else the ones whose content no check saw, or not since the last "Scan
  // now". Gives how many did not wait already.
  size_t enqueueStored(bool scanNow);
  // Pick one ready path uniformly at random (queueMu_ held). It stays in the bag, so a
  // write during the check shows there. Drops the paths whose rest is over.
  // Sets `nextReadyOut` to the earliest future readyAt when none are ready yet.
  std::string pickReadyPendingLocked(
      std::chrono::steady_clock::time_point* nextReadyOut);
  // Check a picked path, mark its content in the store, and let the path rest.
  void checkPicked(const std::string& path);
};

}  // namespace ces::agent
