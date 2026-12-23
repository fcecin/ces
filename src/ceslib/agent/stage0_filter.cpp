#include <ces/agent/stage0_filter.h>
#include <ces/agent/media_extractors.h>

#include "util.h"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <sstream>

namespace ces::agent {

namespace json = boost::json;

namespace {

// The score of builtin:public_executable.
constexpr uint32_t kPublicExecutableScore = 750;

constexpr const char* kEicarTestString =
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

bool startsWithBytes(const ces::Bytes& b, const uint8_t* sig, size_t n) {
  return b.size() >= n && std::memcmp(b.data(), sig, n) == 0;
}

bool isVisionImageKind(const std::string& kind) {
  return kind == "png" || kind == "jpeg" || kind == "gif" || kind == "webp" ||
         kind == "bmp" || kind == "tiff";
}

bool isVideoKind(const std::string& kind) {
  return kind == "mp4" || kind == "webm" || kind == "mkv" || kind == "mov" ||
         kind == "avi";
}

bool isArchiveKind(const std::string& kind) {
  return kind == "zip" || kind == "gzip";
}

bool isExecutableKind(const std::string& kind) {
  return kind == "elf" || kind == "pe_exe" || kind == "macho";
}

bool isPublicUserZone(const std::string& name) {
  return name.rfind("/p/", 0) == 0 || name.rfind("/f/", 0) == 0 ||
         name.rfind("/h/", 0) == 0;
}

bool hasTextExtensionName(const std::string& p) {
  return detail::endsWithCi(p, ".html") || detail::endsWithCi(p, ".htm") ||
         detail::endsWithCi(p, ".js") || detail::endsWithCi(p, ".mjs") ||
         detail::endsWithCi(p, ".svg") || detail::endsWithCi(p, ".txt") ||
         detail::endsWithCi(p, ".md") || detail::endsWithCi(p, ".json") ||
         detail::endsWithCi(p, ".xml") || detail::endsWithCi(p, ".sh") ||
         detail::endsWithCi(p, ".bash") || detail::endsWithCi(p, ".lua");
}

// Build a printable ASCII scan string (NULs/control bytes stripped) so a
// 1-byte NUL prefix on .html/.js/KV dumps cannot evade EICAR or keyword rules.
std::string buildTextScanBuffer(const ces::Bytes& bytes) {
  std::string out;
  out.reserve(bytes.size());
  for (uint8_t b : bytes) {
    if (b == 0) continue;
    out.push_back(static_cast<char>(b));
  }
  return out;
}

// A plain picture (one colour, or a line of text on white) has few set bits in
// its hash, so all plain pictures are near each other. Such a hash does not name
// one picture. 40 is more than two times the match distance of 18.
constexpr int kMinPHashSetBits = 40;

bool phashNamesOnePicture(const std::string& phashHex) {
  static const std::string kZero(64, '0');
  return hammingDistanceHex256(phashHex, kZero) >= kMinPHashSetBits;
}

}  // namespace

bool isLikelyText(const ces::Bytes& bytes) {
  if (bytes.empty()) return true;
  const size_t n = std::min<size_t>(bytes.size(), 8192);
  size_t suspicious = 0;
  for (size_t i = 0; i < n; ++i) {
    uint8_t c = bytes[i];
    if (c == 0) return false;
    if (c < 0x09 || (c > 0x0D && c < 0x20 && c != 0x1B)) ++suspicious;
  }
  return suspicious * 20 <= n;
}

std::string detectFileKind(const std::string& name, const ces::Bytes& bytes) {
  static constexpr uint8_t kElf[4] = {0x7F, 'E', 'L', 'F'};
  static constexpr uint8_t kPe[2] = {'M', 'Z'};
  static constexpr uint8_t kPdf[4] = {'%', 'P', 'D', 'F'};
  static constexpr uint8_t kPng[4] = {0x89, 'P', 'N', 'G'};
  static constexpr uint8_t kJpg[3] = {0xFF, 0xD8, 0xFF};
  static constexpr uint8_t kGif[4] = {'G', 'I', 'F', '8'};
  static constexpr uint8_t kZip[4] = {'P', 'K', 0x03, 0x04};
  static constexpr uint8_t kGzip[2] = {0x1F, 0x8B};
  static constexpr uint8_t kEbml[4] = {0x1A, 0x45, 0xDF, 0xA3};
  static constexpr uint8_t kTiffLe[4] = {'I', 'I', 0x2A, 0x00};
  static constexpr uint8_t kTiffBe[4] = {'M', 'M', 0x00, 0x2A};
  static constexpr uint8_t kMach1[4] = {0xCF, 0xFA, 0xED, 0xFE};
  static constexpr uint8_t kMach2[4] = {0xFE, 0xED, 0xFA, 0xCF};

  if (startsWithBytes(bytes, kElf, sizeof(kElf))) return "elf";
  if (startsWithBytes(bytes, kMach1, sizeof(kMach1)) ||
      startsWithBytes(bytes, kMach2, sizeof(kMach2)))
    return "macho";
  if (startsWithBytes(bytes, kPe, sizeof(kPe)) && bytes.size() >= 64 &&
      !isLikelyText(bytes))
    return "pe_exe";
  if (startsWithBytes(bytes, kPdf, sizeof(kPdf))) return "pdf";
  if (startsWithBytes(bytes, kPng, sizeof(kPng))) return "png";
  if (startsWithBytes(bytes, kJpg, sizeof(kJpg))) return "jpeg";
  if (startsWithBytes(bytes, kGif, sizeof(kGif))) return "gif";
  if (startsWithBytes(bytes, kTiffLe, sizeof(kTiffLe)) ||
      startsWithBytes(bytes, kTiffBe, sizeof(kTiffBe)))
    return "tiff";
  if (bytes.size() >= 14 && bytes[0] == 'B' && bytes[1] == 'M' &&
      !isLikelyText(bytes))
    return "bmp";
  if (bytes.size() >= 12 &&
      std::memcmp(bytes.data(), "RIFF", 4) == 0 &&
      std::memcmp(bytes.data() + 8, "WEBP", 4) == 0)
    return "webp";
  if (bytes.size() >= 12 &&
      std::memcmp(bytes.data(), "RIFF", 4) == 0 &&
      std::memcmp(bytes.data() + 8, "AVI ", 4) == 0)
    return "avi";
  if (startsWithBytes(bytes, kEbml, sizeof(kEbml))) {
    return detail::endsWithCi(name, ".webm") ? "webm" : "mkv";
  }
  if (bytes.size() >= 12 && std::memcmp(bytes.data() + 4, "ftyp", 4) == 0) {
    if (std::memcmp(bytes.data() + 8, "qt  ", 4) == 0) return "mov";
    return "mp4";
  }
  if (startsWithBytes(bytes, kZip, sizeof(kZip))) return "zip";
  if (startsWithBytes(bytes, kGzip, sizeof(kGzip))) return "gzip";

  if (!isLikelyText(bytes)) return "binary";

  if (detail::endsWithCi(name, ".html") || detail::endsWithCi(name, ".htm"))
    return "html";
  if (detail::endsWithCi(name, ".js") || detail::endsWithCi(name, ".mjs"))
    return "javascript";
  if (detail::endsWithCi(name, ".sh") || detail::endsWithCi(name, ".bash"))
    return "shell_script";
  if (detail::endsWithCi(name, ".lua")) return "lua";
  if (detail::endsWithCi(name, ".md")) return "markdown";
  if (detail::endsWithCi(name, ".json")) return "json";
  if (bytes.size() >= 2 && bytes[0] == '#' && bytes[1] == '!')
    return "shell_script";
  std::string head = detail::lowerAscii(std::string_view(
      reinterpret_cast<const char*>(bytes.data()),
      std::min<size_t>(bytes.size(), 256)));
  if (head.find("<!doctype html") != std::string::npos ||
      head.find("<html") != std::string::npos)
    return "html";
  return "text";
}

Stage0Filter::Stage0Filter() = default;

bool Stage0Filter::loadFile(const std::string& path) {
  std::ifstream f(path);
  if (!f) return false;
  std::ostringstream ss;
  ss << f.rdbuf();
  boost::system::error_code ec;
  json::value v = json::parse(ss.str(), ec);
  if (ec || !v.is_object()) return false;
  const json::object& o = v.as_object();
  std::lock_guard<std::mutex> lk(mu_);
  flagPublicExecutables_ =
      detail::jBool(o, "flag_public_executables", flagPublicExecutables_);
  if (const auto* th = o.if_contains("score_threshold");
      th && (th->is_int64() || th->is_uint64())) {
    int64_t val = th->is_int64() ? th->as_int64()
                                 : static_cast<int64_t>(th->as_uint64());
    persistedThreshold_ =
        static_cast<uint32_t>(std::clamp<int64_t>(val, 0, 1000));
  }
  scanAskedUs_ = detail::jU64(o, "scan_asked_us");
  rules_.clear();
  if (const auto* arr = o.if_contains("rules"); arr && arr->is_array()) {
    for (const auto& item : arr->as_array()) {
      if (!item.is_object()) continue;
      const auto& ro = item.as_object();
      Stage0Rule r;
      r.id = detail::jStr(ro, "id");
      r.kind = detail::jStr(ro, "kind");
      r.pattern = detail::jStr(ro, "pattern");
      r.category = detail::jStr(ro, "category", "policy");
      r.score = static_cast<uint32_t>(
          std::clamp<int64_t>(detail::jI64(ro, "score", 850), 0, 1000));
      r.reason = detail::jStr(ro, "reason");
      if (!r.kind.empty() && !r.pattern.empty()) {
        if (r.id.empty()) {
          r.id = "r" + std::to_string(nextRuleSeq_++);
        } else if (r.id.size() >= 2 && r.id[0] == 'r') {
          uint64_t num = 0;
          bool allDigits = true;
          for (size_t i = 1; i < r.id.size(); ++i) {
            if (r.id[i] < '0' || r.id[i] > '9') { allDigits = false; break; }
            num = num * 10 + static_cast<uint64_t>(r.id[i] - '0');
          }
          if (allDigits && num >= nextRuleSeq_) nextRuleSeq_ = num + 1;
        }
        rules_.push_back(std::move(r));
      }
    }
  }
  flaggedPHashes_.clear();
  if (const auto* ph = o.if_contains("flagged_phashes"); ph && ph->is_array()) {
    for (const auto& item : ph->as_array()) {
      if (!item.is_object()) continue;
      const auto& po = item.as_object();
      FlaggedPHash fp;
      fp.phashHex = detail::jStr(po, "phash");
      fp.score = static_cast<uint32_t>(
          std::clamp<int64_t>(detail::jI64(po, "score", 900), 0, 1000));
      fp.category = detail::jStr(po, "category", "policy");
      if (fp.phashHex.size() == 64) flaggedPHashes_.push_back(std::move(fp));
    }
  }
  return true;
}

bool Stage0Filter::saveFile(const std::string& path) const {
  std::lock_guard<std::mutex> saveLk(saveMu_);
  std::string serialized;
  {
    std::lock_guard<std::mutex> lk(mu_);
    serialized = json::serialize(diskJsonLocked()) + "\n";
  }
  return detail::writeFileAtomic(path, serialized);
}

Stage0Result Stage0Filter::evaluate(const std::string& name,
                                    const std::string& sha256Hex,
                                    const ces::Bytes& sample,
                                    uint64_t totalSize,
                                    bool forceTextScan,
                                    uint32_t threshold, bool released) const {
  Stage0Result res;
  res.fileKind = detectFileKind(name, sample);
  if (totalSize == 0 || sample.empty()) {
    res.decision = Stage0Result::kClean;
    res.reason = "empty file";
    res.matchedRule = "builtin:empty";
    return res;
  }

  const bool text = isLikelyText(sample);
  // A browser gets a file with a text name as text, whatever its first bytes are.
  const bool scanText = text || forceTextScan || hasTextExtensionName(name);

  std::string scanBuf;
  std::string textLower;
  if (scanText) {
    scanBuf = text ? std::string(reinterpret_cast<const char*>(sample.data()),
                                 sample.size())
                   : buildTextScanBuffer(sample);
    textLower = detail::lowerAscii(scanBuf);
  }

  const std::string shaLower = detail::lowerAscii(sha256Hex);
  std::lock_guard<std::mutex> lk(mu_);

  // Explicit precedence:
  //   1. sha256_block (highest priority blocklist)
  //   2. a release by the operator, sha256_allow (both override EICAR/heuristics)
  //   3. builtin:eicar
  //   4. path_prefix_allow
  //   5. custom mime_flag / keyword_flag
  //   6. builtin:public_executable
  if (!shaLower.empty()) {
    for (const auto& r : rules_) {
      if (r.kind == "sha256_block" && r.score >= threshold &&
          shaLower == detail::lowerAscii(r.pattern)) {
        res.decision = Stage0Result::kFlag;
        res.category = r.category;
        res.score = r.score;
        res.reason = r.reason.empty() ? "Blocked SHA-256 hash" : r.reason;
        res.matchedRule = r.id;
        return res;
      }
    }
    for (const auto& r : rules_) {
      if (r.kind == "sha256_allow" && shaLower == detail::lowerAscii(r.pattern)) {
        res.decision = Stage0Result::kClean;
        res.reason = r.reason.empty() ? "Allowlisted SHA-256 hash" : r.reason;
        res.matchedRule = r.id;
        return res;
      }
    }
  }
  if (released) {
    res.decision = Stage0Result::kClean;
    res.reason = "Released by operator";
    res.matchedRule = "builtin:released";
    return res;
  }

  if (scanText && scanBuf.find(kEicarTestString) != std::string::npos) {
    res.decision = Stage0Result::kFlag;
    res.category = "malware";
    res.score = 1000;
    res.reason = "Matched EICAR standard malware test signature";
    res.matchedRule = "builtin:eicar";
    return res;
  }

  for (const auto& r : rules_) {
    if (r.kind == "path_prefix_allow" && !r.pattern.empty() &&
        name.rfind(r.pattern, 0) == 0) {
      res.decision = Stage0Result::kClean;
      res.reason = r.reason.empty() ? ("Allowlisted prefix " + r.pattern) : r.reason;
      res.matchedRule = r.id;
      return res;
    }
  }

  for (const auto& r : rules_) {
    if (r.score < threshold) continue;   // flag rules only from here on
    if (r.kind == "mime_flag" &&
        detail::lowerAscii(res.fileKind) == detail::lowerAscii(r.pattern)) {
      res.decision = Stage0Result::kFlag;
      res.category = r.category;
      res.score = r.score;
      res.reason = r.reason.empty() ? ("Flagged file type: " + res.fileKind) : r.reason;
      res.matchedRule = r.id;
      return res;
    }
    if (r.kind == "keyword_flag" && scanText && !r.pattern.empty() &&
        textLower.find(detail::lowerAscii(r.pattern)) != std::string::npos) {
      res.decision = Stage0Result::kFlag;
      res.category = r.category;
      res.score = r.score;
      res.reason = r.reason.empty() ? ("Matched keyword rule " + r.id) : r.reason;
      res.matchedRule = r.id;
      return res;
    }
  }

  if (flagPublicExecutables_ && kPublicExecutableScore >= threshold &&
      isExecutableKind(res.fileKind) &&
      isPublicUserZone(name)) {
    res.decision = Stage0Result::kFlag;
    res.category = "malware";
    res.score = kPublicExecutableScore;
    res.reason = "Compiled executable (" + res.fileKind + ") uploaded to public zone";
    res.matchedRule = "builtin:public_executable";
    return res;
  }

  if (isVisionImageKind(res.fileKind)) {
    res.decision = Stage0Result::kEscalateImage;
    res.reason = "Image (" + res.fileKind + ") queued for Stage-2 vision";
    return res;
  }
  if (isVideoKind(res.fileKind)) {
    res.decision = Stage0Result::kEscalateVideo;
    res.reason = "Video (" + res.fileKind + ") queued for keyframe inspection";
    return res;
  }
  if (res.fileKind == "pdf") {
    res.decision = Stage0Result::kEscalatePdf;
    res.reason = "PDF queued for text & page inspection";
    return res;
  }
  if (isArchiveKind(res.fileKind)) {
    res.decision = Stage0Result::kEscalateArchive;
    res.reason = "Archive (" + res.fileKind + ") queued for bounded inspection";
    return res;
  }
  if (!scanText || (!forceTextScan && res.fileKind == "binary" &&
                    !hasTextExtensionName(name))) {
    res.decision = Stage0Result::kSkipBinary;
    res.reason = "Non-text " + res.fileKind + " payload";
    res.matchedRule = "builtin:skip_binary";
    return res;
  }

  res.decision = Stage0Result::kEscalate;
  return res;
}

Stage0Result Stage0Filter::evaluateArchiveEntry(
    bool inPublicZone, const std::string& entryName,
    const ces::Bytes& data, uint32_t threshold) const {
  Stage0Result res;
  res.fileKind = detectFileKind(entryName, data);
  if (data.empty()) {
    res.decision = Stage0Result::kClean;
    res.reason = "empty entry";
    res.matchedRule = "builtin:empty";
    return res;
  }

  const bool text = isLikelyText(data);
  const bool scanText =
      text || (res.fileKind == "binary" && hasTextExtensionName(entryName));
  std::string scanBuf;
  std::string textLower;
  if (scanText) {
    scanBuf = text ? std::string(reinterpret_cast<const char*>(data.data()),
                                 data.size())
                   : buildTextScanBuffer(data);
    if (scanBuf.find(kEicarTestString) != std::string::npos) {
      res.decision = Stage0Result::kFlag;
      res.category = "malware";
      res.score = 1000;
      res.reason = "Matched EICAR standard malware test signature";
      res.matchedRule = "builtin:eicar";
      return res;
    }
    textLower = detail::lowerAscii(scanBuf);
  }

  std::lock_guard<std::mutex> lk(mu_);
  for (const auto& r : rules_) {
    if (r.score < threshold) continue;
    if (r.kind == "mime_flag" &&
        detail::lowerAscii(res.fileKind) == detail::lowerAscii(r.pattern)) {
      res.decision = Stage0Result::kFlag;
      res.category = r.category;
      res.score = r.score;
      res.reason = r.reason.empty() ? ("Flagged file type: " + res.fileKind) : r.reason;
      res.matchedRule = r.id;
      return res;
    }
    if (r.kind == "keyword_flag" && scanText && !r.pattern.empty() &&
        textLower.find(detail::lowerAscii(r.pattern)) != std::string::npos) {
      res.decision = Stage0Result::kFlag;
      res.category = r.category;
      res.score = r.score;
      res.reason = r.reason.empty() ? ("Matched keyword rule " + r.id) : r.reason;
      res.matchedRule = r.id;
      return res;
    }
  }

  if (flagPublicExecutables_ && kPublicExecutableScore >= threshold &&
      inPublicZone && isExecutableKind(res.fileKind)) {
    res.decision = Stage0Result::kFlag;
    res.category = "malware";
    res.score = kPublicExecutableScore;
    res.reason = "Compiled executable (" + res.fileKind + ") inside archive in public zone";
    res.matchedRule = "builtin:public_executable";
    return res;
  }

  if (isVisionImageKind(res.fileKind)) {
    res.decision = Stage0Result::kEscalateImage;
    return res;
  }
  if (!scanText) {
    res.decision = Stage0Result::kSkipBinary;
    return res;
  }
  res.decision = Stage0Result::kEscalate;
  return res;
}

bool Stage0Filter::lookupCache(const std::string& sha256Hex,
                               CachedVerdict& out) {
  if (sha256Hex.empty()) return false;
  const std::string key = detail::lowerAscii(sha256Hex);
  std::lock_guard<std::mutex> lk(mu_);
  auto it = cacheIdx_.find(key);
  if (it == cacheIdx_.end()) return false;
  cacheLru_.splice(cacheLru_.begin(), cacheLru_, it->second);
  out = it->second->second;
  return true;
}

void Stage0Filter::storeCache(const std::string& sha256Hex,
                              const CachedVerdict& v) {
  if (sha256Hex.empty()) return;
  const std::string key = detail::lowerAscii(sha256Hex);
  std::lock_guard<std::mutex> lk(mu_);
  auto it = cacheIdx_.find(key);
  if (it != cacheIdx_.end()) {
    it->second->second = v;
    cacheLru_.splice(cacheLru_.begin(), cacheLru_, it->second);
    cacheDirty_ = true;
    ++cacheWritesSinceSave_;
    return;
  }
  if (cacheLru_.size() >= kMaxCacheEntries) {
    cacheIdx_.erase(cacheLru_.back().first);
    cacheLru_.pop_back();
  }
  cacheLru_.emplace_front(key, v);
  cacheIdx_[key] = cacheLru_.begin();
  cacheDirty_ = true;
  ++cacheWritesSinceSave_;
}

void Stage0Filter::forgetCached(const std::string& sha256Hex) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = cacheIdx_.find(detail::lowerAscii(sha256Hex));
  if (it == cacheIdx_.end()) return;
  cacheLru_.erase(it->second);
  cacheIdx_.erase(it);
  cacheDirty_ = true;
  ++cacheWritesSinceSave_;
}

void Stage0Filter::clearCache() {
  std::lock_guard<std::mutex> lk(mu_);
  cacheDirty_ = true;
  ++cacheWritesSinceSave_;
  cacheLru_.clear();
  cacheIdx_.clear();
  flaggedPHashes_.clear();
}

bool Stage0Filter::loadCacheFile(const std::string& path,
                                 const std::string& expectedPolicySha256) {
  std::ifstream f(path);
  if (!f) return false;
  std::ostringstream ss;
  ss << f.rdbuf();
  boost::system::error_code ec;
  json::value v = json::parse(ss.str(), ec);
  if (ec || !v.is_object()) return false;
  const json::object& o = v.as_object();
  const std::string savedPolicySha = detail::jStr(o, "policy_sha256");
  if (expectedPolicySha256.empty() || savedPolicySha != expectedPolicySha256)
    return false;

  std::lock_guard<std::mutex> lk(mu_);
  cacheLru_.clear();
  cacheIdx_.clear();
  if (const auto* arr = o.if_contains("entries"); arr && arr->is_array()) {
    for (const auto& item : arr->as_array()) {
      if (cacheLru_.size() >= kMaxCacheEntries) break;
      if (!item.is_object()) continue;
      const auto& eo = item.as_object();
      std::string key = detail::lowerAscii(detail::jStr(eo, "sha256"));
      if (key.empty() || cacheIdx_.count(key)) continue;
      CachedVerdict cv;
      cv.score = static_cast<uint32_t>(
          std::clamp<int64_t>(detail::jI64(eo, "score", 0), 0, 1000));
      cv.category =
          detail::sanitizeSingleLine(detail::jStr(eo, "category", "clean"), 64);
      cv.reason = detail::sanitizeSingleLine(detail::jStr(eo, "reason"), 240);
      cv.flagged = detail::jBool(eo, "flagged", false);
      // Saved in MRU-to-LRU order; emplace_back preserves exact LRU ordering.
      cacheLru_.emplace_back(key, std::move(cv));
      auto it = std::prev(cacheLru_.end());
      cacheIdx_[it->first] = it;
    }
  }
  cacheDirty_ = false;
  cacheWritesSinceSave_ = 0;
  return true;
}

bool Stage0Filter::saveCacheFile(const std::string& path,
                                 const std::string& policySha256) {
  std::lock_guard<std::mutex> saveLk(cacheSaveMu_);
  std::string serialized;
  {
    std::lock_guard<std::mutex> lk(mu_);
    json::object o;
    o["policy_sha256"] = policySha256;
    json::array arr;
    for (const auto& [sha, cv] : cacheLru_) {
      arr.push_back(json::object{{"sha256", sha},
                                 {"score", cv.score},
                                 {"category", cv.category},
                                 {"reason", cv.reason},
                                 {"flagged", cv.flagged}});
    }
    o["entries"] = std::move(arr);
    serialized = json::serialize(o) + "\n";
    cacheDirty_ = false;
    cacheWritesSinceSave_ = 0;
  }
  const bool ok = detail::writeFileAtomic(path, serialized);
  if (!ok) {
    std::lock_guard<std::mutex> lk(mu_);
    cacheDirty_ = true;
  }
  return ok;
}

bool Stage0Filter::cacheDirty() const {
  std::lock_guard<std::mutex> lk(mu_);
  return cacheDirty_;
}

uint64_t Stage0Filter::cacheWritesSinceSave() const {
  std::lock_guard<std::mutex> lk(mu_);
  return cacheWritesSinceSave_;
}

bool Stage0Filter::lookupFlaggedPHash(const std::string& phashHex,
                                      CachedVerdict& out,
                                      int maxHammingDist) const {
  if (phashHex.size() != 64) return false;
  std::lock_guard<std::mutex> lk(mu_);
  for (const auto& fp : flaggedPHashes_) {
    // An older rules.json can hold such a hash.
    if (!phashNamesOnePicture(fp.phashHex)) continue;
    if (hammingDistanceHex256(phashHex, fp.phashHex) <= maxHammingDist) {
      out.score = fp.score;
      out.category = fp.category;
      out.reason = "Matched previously flagged image (perceptual hash)";
      out.flagged = true;
      return true;
    }
  }
  return false;
}

void Stage0Filter::storeFlaggedPHash(const std::string& phashHex,
                                     uint32_t score,
                                     const std::string& category) {
  if (phashHex.size() != 64) return;
  if (!phashNamesOnePicture(phashHex)) return;
  std::lock_guard<std::mutex> lk(mu_);
  for (const auto& fp : flaggedPHashes_) {
    if (fp.phashHex == phashHex) return;
  }
  if (flaggedPHashes_.size() >= 1024)
    flaggedPHashes_.erase(flaggedPHashes_.begin());
  flaggedPHashes_.push_back(
      FlaggedPHash{phashHex, std::min<uint32_t>(score, 1000u),
                   detail::sanitizeSingleLine(category, 32)});
}

bool Stage0Filter::allowOperatorReleased(const std::string& sha256Hex,
                                         const std::string& phashHex) {
  bool modifiedRules = false;
  std::lock_guard<std::mutex> lk(mu_);
  if (!sha256Hex.empty()) {
    const std::string shaLower = detail::lowerAscii(sha256Hex);
    auto it = cacheIdx_.find(shaLower);
    if (it != cacheIdx_.end()) {
      cacheLru_.erase(it->second);
      cacheIdx_.erase(it);
      cacheDirty_ = true;
      ++cacheWritesSinceSave_;
    }
    // Remove any matching sha256_block rule so operator Release always wins.
    auto beforeErase = rules_.size();
    rules_.erase(
        std::remove_if(rules_.begin(), rules_.end(),
                       [&](const Stage0Rule& r) {
                         return r.kind == "sha256_block" &&
                                detail::lowerAscii(r.pattern) == shaLower;
                       }),
        rules_.end());
    if (rules_.size() != beforeErase) modifiedRules = true;
    bool alreadyAllowed = false;
    for (const auto& r : rules_) {
      if (r.kind == "sha256_allow" &&
          detail::lowerAscii(r.pattern) == shaLower) {
        alreadyAllowed = true;
        break;
      }
    }
    if (!alreadyAllowed) {
      auto idExists = [&](const std::string& cand) {
        for (const auto& existing : rules_)
          if (existing.id == cand) return true;
        return false;
      };
      std::string id;
      do {
        id = "r" + std::to_string(nextRuleSeq_++);
      } while (idExists(id));
      rules_.push_back(Stage0Rule{
          std::move(id), "sha256_allow", shaLower, "clean", 0,
          "Released by operator"});
      modifiedRules = true;
    }
  }
  if (phashHex.size() == 64) {
    auto oldSz = flaggedPHashes_.size();
    flaggedPHashes_.erase(
        std::remove_if(flaggedPHashes_.begin(), flaggedPHashes_.end(),
                       [&](const FlaggedPHash& fp) {
                         return hammingDistanceHex256(phashHex, fp.phashHex) <= 18;
                       }),
        flaggedPHashes_.end());
    if (flaggedPHashes_.size() != oldSz) modifiedRules = true;
  }
  return modifiedRules;
}

std::string Stage0Filter::addRule(Stage0Rule rule) {
  std::lock_guard<std::mutex> lk(mu_);
  if (rule.id.empty()) {
    auto idExists = [&](const std::string& cand) {
      for (const auto& existing : rules_)
        if (existing.id == cand) return true;
      return false;
    };
    do {
      rule.id = "r" + std::to_string(nextRuleSeq_++);
    } while (idExists(rule.id));
  }
  rule.score = std::min<uint32_t>(rule.score, 1000u);
  std::string id = rule.id;
  rules_.push_back(std::move(rule));
  if (!cacheLru_.empty()) {
    cacheDirty_ = true;
    ++cacheWritesSinceSave_;
  }
  cacheLru_.clear();
  cacheIdx_.clear();
  return id;
}

bool Stage0Filter::removeRule(const std::string& id) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = std::remove_if(rules_.begin(), rules_.end(),
                           [&](const Stage0Rule& r) { return r.id == id; });
  if (it == rules_.end()) return false;
  rules_.erase(it, rules_.end());
  if (!cacheLru_.empty()) {
    cacheDirty_ = true;
    ++cacheWritesSinceSave_;
  }
  cacheLru_.clear();
  cacheIdx_.clear();
  return true;
}

std::vector<Stage0Rule> Stage0Filter::rules() const {
  std::lock_guard<std::mutex> lk(mu_);
  return rules_;
}

bool Stage0Filter::isSha256Allowed(const std::string& sha256Hex) const {
  if (sha256Hex.empty()) return false;
  const std::string shaLower = detail::lowerAscii(sha256Hex);
  std::lock_guard<std::mutex> lk(mu_);
  for (const auto& r : rules_) {
    if (r.kind == "sha256_allow" &&
        detail::lowerAscii(r.pattern) == shaLower) {
      return true;
    }
  }
  return false;
}

bool Stage0Filter::addAutoBlockRuleIfUnallowed(Stage0Rule rule,
                                               size_t maxAutoRules) {
  const std::string patLow = detail::lowerAscii(rule.pattern);
  if (patLow.empty()) return false;
  std::lock_guard<std::mutex> lk(mu_);
  size_t autoCount = 0;
  for (const auto& r : rules_) {
    if (r.kind == "sha256_allow" && detail::lowerAscii(r.pattern) == patLow) {
      return false;
    }
    if (r.kind == "sha256_block" && detail::lowerAscii(r.pattern) == patLow) {
      return false;
    }
    if (r.id.rfind("audit_flag_", 0) == 0) autoCount++;
  }
  while (autoCount >= maxAutoRules) {
    auto it = std::find_if(rules_.begin(), rules_.end(),
                           [](const Stage0Rule& r) {
                             return r.id.rfind("audit_flag_", 0) == 0;
                           });
    if (it == rules_.end()) break;
    rules_.erase(it);
    autoCount--;
  }
  rule.score = std::min<uint32_t>(rule.score, 1000u);
  rules_.push_back(std::move(rule));
  if (!cacheLru_.empty()) {
    cacheDirty_ = true;
    ++cacheWritesSinceSave_;
  }
  cacheLru_.clear();
  cacheIdx_.clear();
  return true;
}

void Stage0Filter::setFlagPublicExecutables(bool on) {
  std::lock_guard<std::mutex> lk(mu_);
  flagPublicExecutables_ = on;
  if (!cacheLru_.empty()) {
    cacheDirty_ = true;
    ++cacheWritesSinceSave_;
  }
  cacheLru_.clear();
  cacheIdx_.clear();
}

bool Stage0Filter::flagPublicExecutables() const {
  std::lock_guard<std::mutex> lk(mu_);
  return flagPublicExecutables_;
}

std::optional<uint32_t> Stage0Filter::persistedThreshold() const {
  std::lock_guard<std::mutex> lk(mu_);
  return persistedThreshold_;
}

void Stage0Filter::setPersistedThreshold(uint32_t threshold) {
  std::lock_guard<std::mutex> lk(mu_);
  persistedThreshold_ = std::min<uint32_t>(threshold, 1000u);
}

uint64_t Stage0Filter::scanAskedUs() const {
  std::lock_guard<std::mutex> lk(mu_);
  return scanAskedUs_;
}

void Stage0Filter::setScanAskedUs(uint64_t us) {
  std::lock_guard<std::mutex> lk(mu_);
  scanAskedUs_ = us;
}

json::object Stage0Filter::controlSummaryJson() const {
  std::lock_guard<std::mutex> lk(mu_);
  json::object o;
  o["flag_public_executables"] = flagPublicExecutables_;
  if (persistedThreshold_) o["score_threshold"] = *persistedThreshold_;
  o["cache_entries"] = cacheLru_.size();
  o["flagged_phash_count"] = flaggedPHashes_.size();
  json::array arr;
  for (const auto& r : rules_) {
    json::object ro;
    ro["id"] = r.id;
    ro["kind"] = r.kind;
    ro["pattern"] = r.pattern;
    ro["category"] = r.category;
    ro["score"] = r.score;
    ro["reason"] = r.reason;
    arr.push_back(std::move(ro));
  }
  o["rules"] = std::move(arr);
  return o;
}

json::object Stage0Filter::diskJsonLocked() const {
  json::object o;
  o["flag_public_executables"] = flagPublicExecutables_;
  if (persistedThreshold_) o["score_threshold"] = *persistedThreshold_;
  if (scanAskedUs_ > 0) o["scan_asked_us"] = scanAskedUs_;
  json::array arr;
  for (const auto& r : rules_) {
    json::object ro;
    ro["id"] = r.id;
    ro["kind"] = r.kind;
    ro["pattern"] = r.pattern;
    ro["category"] = r.category;
    ro["score"] = r.score;
    ro["reason"] = r.reason;
    arr.push_back(std::move(ro));
  }
  o["rules"] = std::move(arr);
  json::array phArr;
  for (const auto& fp : flaggedPHashes_) {
    phArr.push_back(json::object{{"phash", fp.phashHex},
                                 {"score", fp.score},
                                 {"category", fp.category}});
  }
  o["flagged_phashes"] = std::move(phArr);
  return o;
}

}  // namespace ces::agent
