// Portable RAII temporary directory helper for tests (no Boost.Filesystem
// dependency). Uses a short 8-hex-char suffix so AF_UNIX socket paths stay
// comfortably below macOS/BSD's 104-byte sockaddr_un::sun_path ceiling.

#pragma once

#include <cstdio>
#include <filesystem>
#include <random>
#include <stdexcept>
#include <string>

#ifndef _WIN32
#include <sys/resource.h>

#include <csignal>
#endif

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

#ifndef _WIN32
/// A full disk for this process: a write past byte `fileBytes` of a file fails, and
/// an open does not. Print nothing while it lives.
struct FullDisk {
  rlimit old{};
  explicit FullDisk(rlim_t fileBytes = 0) {
    std::signal(SIGXFSZ, SIG_IGN);
    ::getrlimit(RLIMIT_FSIZE, &old);
    rlimit cut = old;
    cut.rlim_cur = fileBytes;
    ::setrlimit(RLIMIT_FSIZE, &cut);
  }
  ~FullDisk() {
    ::setrlimit(RLIMIT_FSIZE, &old);
    std::signal(SIGXFSZ, SIG_DFL);
  }
};
#endif

}  // namespace ces::test_util
