#pragma once

#include <ces/buffer.h>

#include <boost/json.hpp>

#include <cstdint>
#include <list>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace ces::agent {

struct Stage0Rule {
  std::string id;
  // Rule kinds:
  //   "sha256_block"      - immediate flag when file SHA-256 matches `pattern`
  //   "sha256_allow"      - immediate clean when file SHA-256 matches `pattern`
  //   "path_prefix_allow" - immediate clean when path starts with `pattern`
  //   "keyword_flag"      - immediate flag when text contains `pattern` (case-insensitive)
  //   "mime_flag"         - immediate flag when detected kind matches `pattern`
  std::string kind;
  std::string pattern;
  std::string category = "policy";
  uint32_t score = 850;
  std::string reason;
};

struct Stage0Result {
  enum Decision : uint8_t {
    kClean,           // safe without Stage-2 LLM
    kEscalate,        // inspect text via Stage-2 builtin:think
    kEscalateImage,   // inspect image (png/jpeg/gif/webp/bmp/tiff) via Stage-2 vision
    kEscalateVideo,   // extract keyframes (ffmpeg) -> Stage-2 vision
    kEscalatePdf,     // extract text + page renders (poppler) -> Stage-2 text/vision
    kEscalateArchive, // bounded ZIP/gzip unpack -> inspect inner entries
    kFlag,            // immediate policy/malware hit without LLM cost
    kSkipBinary       // unrecognized/unextractable binary: optional AV sweep or skip
  };
  Decision decision = kEscalate;
  std::string fileKind;     // e.g. "text", "html", "elf", "pe_exe", "png", "binary"
  std::string category = "clean";
  uint32_t score = 0;       // 0..1000
  std::string reason;
  std::string matchedRule;  // rule id or "builtin:*"
};

struct CachedVerdict {
  uint32_t score = 0;
  std::string category;
  std::string reason;
  bool flagged = false;
};

// Pure helpers exposed for unit testing.
std::string detectFileKind(const std::string& name, const ces::Bytes& bytes);
bool isLikelyText(const ces::Bytes& bytes);

class Stage0Filter {
 public:
  Stage0Filter();

  bool loadFile(const std::string& path);
  bool saveFile(const std::string& path) const;

  // A flag rule with a score under `threshold` cannot hide the file. It is
  // skipped, so that the file gets the other checks. `released` (the operator
  // released the file) counts as a sha256_allow rule.
  Stage0Result evaluate(const std::string& name, const std::string& sha256Hex,
                        const ces::Bytes& sample, uint64_t totalSize,
                        bool forceTextScan = false,
                        uint32_t threshold = 0, bool released = false) const;

  // Evaluate an extracted archive member or KV text dump WITHOUT applying
  // path_prefix_allow or hash allowlists (prevents forged member-name bypass).
  Stage0Result evaluateArchiveEntry(bool inPublicZone,
                                    const std::string& entryName,
                                    const ces::Bytes& data,
                                    uint32_t threshold = 0) const;

  // Bounded LRU SHA-256 verdict cache (keyed by sha256Hex).
  bool lookupCache(const std::string& sha256Hex, CachedVerdict& out);
  void storeCache(const std::string& sha256Hex, const CachedVerdict& v);
  void forgetCached(const std::string& sha256Hex);
  void clearCache();
  // Persist/restore the bounded LRU SHA-256 verdict cache keyed to the active
  // POLICY.md SHA-256. A mismatched policy hash automatically discards stale
  // entries on load (including after offline manual edits to POLICY.md).
  bool loadCacheFile(const std::string& path,
                     const std::string& expectedPolicySha256);
  bool saveCacheFile(const std::string& path,
                     const std::string& policySha256);
  bool cacheDirty() const;
  uint64_t cacheWritesSinceSave() const;

  // Perceptual 256-bit dHash cache for flagged images (Hamming <= maxDist).
  // Deliberately stores NO untrusted LLM text — only hash, score, category.
  struct FlaggedPHash {
    std::string phashHex;
    uint32_t score = 0;
    std::string category;
  };
  bool lookupFlaggedPHash(const std::string& phashHex, CachedVerdict& out,
                          int maxHammingDist = 18) const;
  void storeFlaggedPHash(const std::string& phashHex, uint32_t score,
                         const std::string& category);

  // Called when the operator Releases a quarantined file in WebAdmin:
  // evicts cached SHA-256 & matching pHashes and adds a sha256_allow rule
  // so subsequent scans never re-quarantine the operator-released content.
  bool allowOperatorReleased(const std::string& sha256Hex,
                             const std::string& phashHex = "");

  // Rule & persisted threshold management (Control Plane).
  std::string addRule(Stage0Rule rule);
  bool removeRule(const std::string& id);
  std::vector<Stage0Rule> rules() const;
  bool isSha256Allowed(const std::string& sha256Hex) const;
  // Atomically check sha256_allow + sha256_block dedup, evict oldest
  // audit_flag_* rules beyond maxAutoRules, and append `rule` under mu_.
  bool addAutoBlockRuleIfUnallowed(Stage0Rule rule, size_t maxAutoRules);
  void setFlagPublicExecutables(bool on);
  bool flagPublicExecutables() const;
  std::optional<uint32_t> persistedThreshold() const;
  void setPersistedThreshold(uint32_t threshold);
  // When the operator pressed "Scan now" last, in microseconds (0 = never). A
  // restart goes on with the files that have no check since then.
  uint64_t scanAskedUs() const;
  void setScanAskedUs(uint64_t us);

  // Safe summary for WebAdmin & Control Plane: omits flagged_phashes array
  // (and never exposes untrusted Data-Plane text) — includes only rule list
  // plus integer counts.
  boost::json::object controlSummaryJson() const;

 private:
  boost::json::object diskJsonLocked() const;

  mutable std::mutex mu_;
  mutable std::mutex saveMu_;
  mutable std::mutex cacheSaveMu_;
  bool flagPublicExecutables_ = true;
  std::optional<uint32_t> persistedThreshold_;
  uint64_t scanAskedUs_ = 0;
  std::vector<Stage0Rule> rules_;
  uint64_t nextRuleSeq_ = 1;

  static constexpr size_t kMaxCacheEntries = 4096;
  std::list<std::pair<std::string, CachedVerdict>> cacheLru_;
  std::unordered_map<std::string,
                     std::list<std::pair<std::string, CachedVerdict>>::iterator>
      cacheIdx_;
  bool cacheDirty_ = false;
  uint64_t cacheWritesSinceSave_ = 0;

  std::vector<FlaggedPHash> flaggedPHashes_;
};

}  // namespace ces::agent
