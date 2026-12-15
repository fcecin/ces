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
#include <string>
#include <thread>
#include <vector>

namespace ces {
class CesServer;
}

namespace ces::agent {

struct ThinkCallResult {
  bool ok = false;
  std::string error;
  std::string content;
  boost::json::array toolCalls;
  std::string finishReason;
  uint64_t promptTokens = 0;
  uint64_t cachedTokens = 0;
  uint64_t outputTokens = 0;
};

// Abstract backend for ContentMonitor: production uses CesServer directly
// (zero UDS/base64 copies); unit tests inject a lightweight deterministic fake.
class AgentBackend {
 public:
  virtual ~AgentBackend() = default;

  virtual ThinkCallResult think(const std::string& chatJson, uint32_t maxOut,
                                bool reasoning,
                                const std::string& modelOverride) = 0;
  virtual bool hasThinkBackend() const = 0;
  virtual std::string serverName() const = 0;
  virtual std::string thinkModel() const = 0;
  virtual std::string thinkBaseUrl() const = 0;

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
};

struct ContentMonitorConfig {
  std::string action = "quarantine";  // report | quarantine | delete
  std::vector<std::string> zones = {"/h/", "/f/", "/p/"};
  uint64_t dailyTokenBudget = 2'000'000;
  uint32_t maxScanBytes = 262'144;
  uint32_t chunkBytes = 32'768;
  uint32_t scoreThreshold = 700;
  bool visionEnabled = true;
  std::string model;                  // optional override (empty = server think_model)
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
  std::string stage;        // stage0 | stage0_av | stage0_phash | stage0_archive | cache | stage2* | skip_binary | error
  uint32_t score = 0;
  std::string category;
  std::string actionTaken;  // pass | report | quarantine | delete | skip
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
  void stop();

  void setChangeCallback(std::function<void()> cb);

  // Enqueue one path with a short write debounce so multi-chunk uploads finish
  // before scanning once.
  void enqueueFile(const std::string& path, uint32_t debounceMs = 400);
  // Scan one file synchronously (used by worker thread & unit tests).
  ScanRecord scanFileNow(const std::string& path);
  // Queue every non-quarantined file in configured zones. Returns count queued.
  size_t enqueueBacklog();
  // Called when an operator releases a quarantined file so it isn't
  // immediately re-quarantined on future scans.
  void onOperatorRelease(const std::string& path);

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
  void _testSetTools(ToolCapabilities t) { tools_ = std::move(t); }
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
                           const std::string& policyText, uint32_t threshold,
                           const std::string& userContext,
                           bool usePerceptualHash, uint32_t& outScore,
                           std::string& outCategory, std::string& outReason,
                           bool& outPerceptualHit, std::string& outError);

  std::string applyAction(const ScanCtx& ctx, uint32_t score,
                          const std::string& category,
                          const std::string& reason);
  ScanRecord finishScan(ScanRecord rec);

  void loadPersistentState();
  void saveRulesFile();
  void savePolicyFile(const std::string& text);
  void logActivity(const std::string& msg);
  void appendAuditLog(const ScanRecord& rec);
  std::string executeControlTool(const std::string& toolName,
                                 const std::string& argsJson);
  std::string buildControlSystemPrompt() const;
  std::string buildRuntimeStatusNote() const;

  CesServer* server_ = nullptr;
  std::unique_ptr<AgentBackend> ownedBackend_;
  AgentBackend* backend_ = nullptr;
  ContentMonitorConfig cfg_;
  std::unique_ptr<AgentBudgetTracker> budget_;
  Stage0Filter stage0_;
  ToolCapabilities tools_;
  uint64_t fileHookId_ = 0;

  mutable std::mutex changeMu_;
  std::function<void()> changeCb_;

  mutable std::mutex mu_;
  bool paused_ = false;
  bool scanning_ = false;
  bool budgetExhausted_ = false;
  std::string currentFile_;
  std::string policy_;
  uint64_t scannedCount_ = 0;
  uint64_t stage0FilteredCount_ = 0;
  uint64_t llmCallsCount_ = 0;
  uint64_t flaggedCount_ = 0;
  uint64_t quarantinedCount_ = 0;
  uint64_t deletedCount_ = 0;
  std::deque<std::string> activityLog_;
  std::deque<ChatMessage> chatHistory_;

  std::mutex diskMu_;
  std::mutex queueMu_;
  std::condition_variable queueCv_;
  std::deque<std::string> pendingReleases_;
  std::map<std::string, std::chrono::steady_clock::time_point> pendingScans_;
  std::atomic<bool> stop_{false};
  std::thread workerThread_;
};

}  // namespace ces::agent
