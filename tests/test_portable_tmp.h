// Portable RAII temporary directory helper for tests (no Boost.Filesystem
// dependency). Uses a short 8-hex-char suffix so AF_UNIX socket paths stay
// comfortably below macOS/BSD's 104-byte sockaddr_un::sun_path ceiling.

#pragma once

#include <cstdio>
#include <filesystem>
#include <random>
#include <stdexcept>
#include <string>

namespace ces::test_util {

inline std::filesystem::path makeShortTempDir(const std::string& prefix) {
  std::mt19937 rng(std::random_device{}());
  char hex[16];
  for (int i = 0; i < 64; ++i) {
    std::snprintf(hex, sizeof hex, "%08x", static_cast<unsigned>(rng()));
    auto dir = std::filesystem::temp_directory_path() / (prefix + "_" + hex);
    std::error_code ec;
    if (std::filesystem::create_directories(dir, ec)) return dir;
  }
  throw std::runtime_error("makeShortTempDir failed");
}

struct TempDirGuard {
  std::filesystem::path path;
  explicit TempDirGuard(const std::string& prefix)
      : path(makeShortTempDir(prefix)) {}
  ~TempDirGuard() {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
  }
  TempDirGuard(const TempDirGuard&) = delete;
  TempDirGuard& operator=(const TempDirGuard&) = delete;
};

}  // namespace ces::test_util
