#pragma once

// Internal helpers shared across src/ceslib/agent/*.cpp.
// Reuses Crypto++ and ces::bytesToHex instead of hand-rolling codecs.

#include <ces/buffer.h>
#include <ces/util/hex.h>

#include <boost/json.hpp>
#include <cryptopp/base64.h>
#include <cryptopp/filters.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace ces::agent::detail {

inline std::string lowerAscii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) out.push_back(static_cast<char>(std::tolower(c)));
  return out;
}

inline std::string trim(std::string_view s) {
  size_t b = 0;
  while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
  size_t e = s.size();
  while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
  return std::string(s.substr(b, e - b));
}

inline bool endsWithCi(std::string_view s, std::string_view suf) {
  if (s.size() < suf.size()) return false;
  return lowerAscii(s.substr(s.size() - suf.size())) == lowerAscii(suf);
}

// Truncate valid UTF-8 to at most `maxBytes` without splitting a multi-byte
// codepoint (never breaks thinkValidUtf8()).
inline std::string truncateUtf8(std::string_view s, size_t maxBytes) {
  if (s.size() <= maxBytes) return std::string(s);
  size_t cut = maxBytes;
  while (cut > 0 && (static_cast<uint8_t>(s[cut]) & 0xC0) == 0x80) --cut;
  return std::string(s.substr(0, cut));
}

// Strictly validate UTF-8 (matching thinkValidUtf8(): rejects overlongs,
// UTF-16 surrogates U+D800..U+DFFF, and codepoints > U+10FFFF) and strip
// NUL / control bytes except \n, \r, \t.
inline std::string sanitizeUtf8ForPrompt(std::string_view bytes) {
  std::string out;
  out.reserve(bytes.size());
  size_t i = 0;
  const size_t n = bytes.size();
  while (i < n) {
    uint8_t c = static_cast<uint8_t>(bytes[i]);
    if (c < 0x80) {
      if (c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c != 0x7F))
        out.push_back(static_cast<char>(c));
      else
        out.push_back(' ');
      ++i;
      continue;
    }
    size_t seq = 0;
    uint32_t cp = 0;
    if ((c & 0xE0) == 0xC0 && c >= 0xC2) {
      seq = 2;
      cp = c & 0x1Fu;
    } else if ((c & 0xF0) == 0xE0) {
      seq = 3;
      cp = c & 0x0Fu;
    } else if ((c & 0xF8) == 0xF0 && c <= 0xF4) {
      seq = 4;
      cp = c & 0x07u;
    }
    bool ok = (seq >= 2 && i + seq <= n);
    for (size_t k = 1; ok && k < seq; ++k) {
      uint8_t b = static_cast<uint8_t>(bytes[i + k]);
      if ((b & 0xC0) != 0x80) ok = false;
      else cp = (cp << 6) | (b & 0x3Fu);
    }
    if (ok) {
      if ((seq == 2 && cp < 0x80u) ||
          (seq == 3 && (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu))) ||
          (seq == 4 && (cp < 0x10000u || cp > 0x10FFFFu))) {
        ok = false;
      }
    }
    if (ok) {
      out.append(bytes.data() + i, seq);
      i += seq;
    } else {
      out.push_back('?');
      ++i;
    }
  }
  return out;
}

inline std::string sanitizeSingleLine(std::string_view s, size_t maxBytes) {
  std::string clean = sanitizeUtf8ForPrompt(s);
  for (char& c : clean) {
    if (c == '\r' || c == '\n' || c == '\t') c = ' ';
  }
  return truncateUtf8(clean, maxBytes);
}

inline std::string base64Encode(const uint8_t* data, size_t len) {
  std::string out;
  CryptoPP::Base64Encoder enc(new CryptoPP::StringSink(out),
                              /*insertLineBreaks=*/false);
  if (len > 0) enc.Put(data, len);
  enc.MessageEnd();
  return out;
}

// The text of a signed head (/k/). Its file is a JSON object that holds it in base64.
inline std::optional<ces::Bytes> headText(const ces::Bytes& file) {
  boost::system::error_code ec;
  const auto head = boost::json::parse(
      std::string_view(reinterpret_cast<const char*>(file.data()), file.size()), ec);
  const auto* o = ec ? nullptr : head.if_object();
  const auto* text = o ? o->if_contains("payload_b64") : nullptr;
  if (!text || !text->is_string()) return std::nullopt;
  std::string out;
  CryptoPP::StringSource(std::string(text->get_string()), /*pumpAll=*/true,
                         new CryptoPP::Base64Decoder(new CryptoPP::StringSink(out)));
  return ces::Bytes(out.begin(), out.end());
}

inline std::string randomNonceHex() {
  thread_local std::mt19937_64 rng([]() {
    std::random_device rd;
    return (static_cast<uint64_t>(rd()) << 32) ^ static_cast<uint64_t>(rd());
  }());
  uint64_t v = rng();
  uint8_t bytes[8];
  std::memcpy(bytes, &v, sizeof(bytes));
  return ces::bytesToHex(std::span<const uint8_t>(bytes, sizeof(bytes)));
}

inline bool writeFileAtomic(const std::filesystem::path& p,
                            std::string_view content) {
  static std::atomic<uint64_t> tmpSeq{0};
  std::error_code ec;
  if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path(), ec);
  auto tmp = p;
  tmp += ".tmp." + std::to_string(::getpid()) + "." +
         std::to_string(tmpSeq.fetch_add(1, std::memory_order_relaxed));
  {
    std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    if (!content.empty())
      f.write(content.data(), static_cast<std::streamsize>(content.size()));
    f.flush();
    if (!f) {
      f.close();
      std::filesystem::remove(tmp, ec);
      return false;
    }
  }
  std::filesystem::rename(tmp, p, ec);
  if (ec) {
    std::filesystem::remove(tmp, ec);
    return false;
  }
  return true;
}

// Single canonical zone check: private /m* and operator /s* are ALWAYS refused,
// and an empty zone list matches nothing (never wildcard-expands).
inline bool zoneAllowed(const std::vector<std::string>& zones,
                        std::string_view path) {
  if (path.rfind("/m", 0) == 0 || path.rfind("/s", 0) == 0) return false;
  if (zones.empty()) return false;
  for (const auto& z : zones) {
    if (z.empty() || z.rfind("/m", 0) == 0 || z.rfind("/s", 0) == 0) continue;
    if (z.back() == '/') {
      if (path.rfind(z, 0) == 0) return true;
    } else {
      if (path == z ||
          (path.size() > z.size() && path.compare(0, z.size(), z) == 0 &&
           path[z.size()] == '/'))
        return true;
    }
  }
  return false;
}

inline std::string jStr(const boost::json::object& o, std::string_view key,
                        const std::string& def = {}) {
  if (const auto* v = o.if_contains(key); v && v->is_string())
    return std::string(v->as_string());
  return def;
}

inline int64_t jI64(const boost::json::object& o, std::string_view key,
                    int64_t def = 0) {
  if (const auto* v = o.if_contains(key)) {
    if (v->is_int64()) return v->as_int64();
    if (v->is_uint64()) return static_cast<int64_t>(v->as_uint64());
  }
  return def;
}

inline uint64_t jU64(const boost::json::object& o, std::string_view key,
                     uint64_t def = 0) {
  if (const auto* v = o.if_contains(key)) {
    if (v->is_uint64()) return v->as_uint64();
    if (v->is_int64() && v->as_int64() >= 0)
      return static_cast<uint64_t>(v->as_int64());
  }
  return def;
}

inline bool jBool(const boost::json::object& o, std::string_view key,
                  bool def = false) {
  if (const auto* v = o.if_contains(key); v && v->is_bool())
    return v->as_bool();
  return def;
}

}  // namespace ces::agent::detail
