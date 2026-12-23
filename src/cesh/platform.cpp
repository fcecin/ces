#include "platform.h"

#include <algorithm>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <iostream>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <fcntl.h>
#include <io.h>
#else
#include <cerrno>
#include <poll.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace ces::platform {

namespace {

thread_local bool g_stdioCaptured = false;

bool setProcessEnv(const char* name, const char* value) {
#ifdef _WIN32
  ::SetEnvironmentVariableA(name, value);
  return ::_putenv_s(name, value) == 0;
#else
  return ::setenv(name, value, 1) == 0;
#endif
}

std::ptrdiff_t writeStdoutRaw(const void* buf, std::size_t len) {
  if (len == 0) return 0;
#ifdef _WIN32
  const unsigned int chunk =
    static_cast<unsigned int>(std::min<std::size_t>(len, 1u << 30));
  return ::_write(::_fileno(stdout), buf, chunk);
#else
  for (;;) {
    ssize_t n = ::write(STDOUT_FILENO, buf, len);
    if (n < 0 && errno == EINTR) continue;
    // On a terminal, stdin and stdout are one open file. An async reader of
    // stdin makes stdout non-blocking too, so wait here until it has room.
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      pollfd p{STDOUT_FILENO, POLLOUT, 0};
      if (::poll(&p, 1, -1) < 0 && errno != EINTR)
        return static_cast<std::ptrdiff_t>(-1);
      continue;
    }
    return static_cast<std::ptrdiff_t>(n);
  }
#endif
}

#ifdef _WIN32
bool isConsoleHandle(DWORD stdHandleId) {
  HANDLE h = ::GetStdHandle(stdHandleId);
  DWORD mode = 0;
  return h != INVALID_HANDLE_VALUE && h != nullptr && ::GetConsoleMode(h, &mode) != 0;
}

void appendUtf8(std::string& dst, std::uint32_t cp) {
  if (cp < 0x80) {
    dst.push_back(static_cast<char>(cp));
  } else if (cp < 0x800) {
    dst.push_back(static_cast<char>(0xC0 | (cp >> 6)));
    dst.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else if (cp < 0x10000) {
    dst.push_back(static_cast<char>(0xE0 | (cp >> 12)));
    dst.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    dst.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else if (cp <= 0x10FFFF) {
    dst.push_back(static_cast<char>(0xF0 | (cp >> 18)));
    dst.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
    dst.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    dst.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  }
}
#endif

}  // namespace

ScopedStdioCapture::ScopedStdioCapture() : prev_(g_stdioCaptured) {
  g_stdioCaptured = true;
}

ScopedStdioCapture::~ScopedStdioCapture() {
  g_stdioCaptured = prev_;
}

bool isStdioCaptured() { return g_stdioCaptured; }

bool isStdinTty() {
  if (g_stdioCaptured) return false;
#ifdef _WIN32
  return isConsoleHandle(STD_INPUT_HANDLE);
#else
  return ::isatty(STDIN_FILENO) != 0;
#endif
}

bool isStdoutTty() {
  if (g_stdioCaptured) return false;
#ifdef _WIN32
  return isConsoleHandle(STD_OUTPUT_HANDLE);
#else
  return ::isatty(STDOUT_FILENO) != 0;
#endif
}

void initConsole() {
#ifdef _WIN32
  HANDLE hOut = ::GetStdHandle(STD_OUTPUT_HANDLE);
  DWORD mode = 0;
  if (hOut != INVALID_HANDLE_VALUE && hOut != nullptr && ::GetConsoleMode(hOut, &mode)) {
    ::SetConsoleOutputCP(CP_UTF8);
    ::SetConsoleCP(CP_UTF8);
    if ((mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) == 0) {
      ::SetConsoleMode(hOut, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    }
  }
#endif
}

bool stdoutSupportsAnsi() {
  if (!isStdoutTty()) return false;
#ifdef _WIN32
  HANDLE hOut = ::GetStdHandle(STD_OUTPUT_HANDLE);
  DWORD mode = 0;
  if (hOut != INVALID_HANDLE_VALUE && hOut != nullptr && ::GetConsoleMode(hOut, &mode)) {
    ::SetConsoleOutputCP(CP_UTF8);
    if ((mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0) return true;
    return ::SetConsoleMode(hOut, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0;
  }
  return false;
#else
  return true;
#endif
}

void setStdinBinary() {
  if (g_stdioCaptured) return;
#ifdef _WIN32
  if (!isStdinTty()) {
    std::fflush(stdin);
    ::_setmode(::_fileno(stdin), _O_BINARY);
  }
#endif
}

void setStdoutBinary() {
  if (g_stdioCaptured) return;
#ifdef _WIN32
  if (!isStdoutTty()) {
    std::cout.flush();
    std::fflush(stdout);
    ::_setmode(::_fileno(stdout), _O_BINARY);
  }
#endif
}

void setStdioRawBinary() {
  if (g_stdioCaptured) return;
#ifdef _WIN32
  std::cout.flush();
  std::fflush(stdout);
  std::fflush(stdin);
  ::_setmode(::_fileno(stdin), _O_BINARY);
  ::_setmode(::_fileno(stdout), _O_BINARY);
#endif
}

std::string homeDir() {
  if (const char* h = std::getenv("HOME"); h && *h) return h;
#ifdef _WIN32
  if (const char* h = std::getenv("USERPROFILE"); h && *h) return h;
  const char* drive = std::getenv("HOMEDRIVE");
  const char* path = std::getenv("HOMEPATH");
  if (drive && *drive && path && *path) return std::string(drive) + path;
#endif
  return "";
}

std::string readSecretLine(const std::string& prompt) {
  std::cout << prompt << std::flush;
#ifdef _WIN32
  HANDLE hIn = ::GetStdHandle(STD_INPUT_HANDLE);
  DWORD oldMode = 0;
  const bool hide = isStdinTty() && hIn != INVALID_HANDLE_VALUE && hIn != nullptr &&
                    ::GetConsoleMode(hIn, &oldMode) != 0;
  if (hide) {
    ::SetConsoleMode(hIn, oldMode & ~static_cast<DWORD>(ENABLE_ECHO_INPUT));
  }
  std::string v;
  std::getline(std::cin, v);
  if (!v.empty() && v.back() == '\r') v.pop_back();
  if (hide) {
    ::SetConsoleMode(hIn, oldMode);
    std::cout << "\n";
  }
  return v;
#else
  termios old{};
  const bool hide = isStdinTty() && ::tcgetattr(STDIN_FILENO, &old) == 0;
  if (hide) {
    termios quiet = old;
    quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO);
    ::tcsetattr(STDIN_FILENO, TCSANOW, &quiet);
  }
  std::string v;
  std::getline(std::cin, v);
  if (hide) {
    ::tcsetattr(STDIN_FILENO, TCSANOW, &old);
    std::cout << "\n";
  }
  return v;
#endif
}

std::ptrdiff_t readStdinRaw(void* buf, std::size_t len) {
  if (len == 0) return 0;
#ifdef _WIN32
  const unsigned int chunk =
    static_cast<unsigned int>(std::min<std::size_t>(len, 1u << 30));
  return ::_read(::_fileno(stdin), buf, chunk);
#else
  for (;;) {
    ssize_t n = ::read(STDIN_FILENO, buf, len);
    if (n < 0 && errno == EINTR) continue;
    return static_cast<std::ptrdiff_t>(n);
  }
#endif
}

bool writeAllStdoutRaw(const void* buf, std::size_t len) {
  const auto* p = static_cast<const char*>(buf);
  std::size_t off = 0;
  while (off < len) {
    std::ptrdiff_t n = writeStdoutRaw(p + off, len - off);
    if (n <= 0) return false;
    off += static_cast<std::size_t>(n);
  }
  return true;
}

bool stdoutReaderGone() {
#ifdef _WIN32
  return false;
#else
  // macOS reports a closed reader only when the request names an event. For a device
  // such as /dev/null it gives POLLNVAL.
  pollfd p{STDOUT_FILENO, POLLOUT, 0};
  return ::poll(&p, 1, 0) > 0 && (p.revents & (POLLERR | POLLHUP)) != 0;
#endif
}

bool replaceFileAtomic(const std::filesystem::path& tmp,
                       const std::filesystem::path& dst,
                       std::error_code& ec) {
#ifdef _WIN32
  if (::MoveFileExW(tmp.c_str(), dst.c_str(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
    ec.clear();
    return true;
  }
  ec = std::error_code(static_cast<int>(::GetLastError()), std::system_category());
  return false;
#else
  std::filesystem::rename(tmp, dst, ec);
  return !ec;
#endif
}

std::string defaultShell() {
  if (const char* s = std::getenv("SHELL"); s && *s) return s;
#ifdef _WIN32
  if (const char* s = std::getenv("COMSPEC"); s && *s) return s;
  return "cmd.exe";
#else
  return "/bin/sh";
#endif
}

std::string envExportHint(const std::string& name, const std::string& value) {
#ifdef _WIN32
  if (const char* s = std::getenv("SHELL"); s && *s) {
    return "export " + name + "=" + value;
  }
  return "set " + name + "=" + value;
#else
  return "export " + name + "=" + value;
#endif
}

int runInteractiveShellWithEnv(const std::string& shell,
                               const std::string& envName,
                               const std::string& envVal) {
  setProcessEnv(envName.c_str(), envVal.c_str());
#ifdef _WIN32
  // Ignore Ctrl+C in parent cesh while the interactive subshell owns the console.
  auto prevSigInt = std::signal(SIGINT, SIG_IGN);
  STARTUPINFOA si{};
  si.cb = sizeof si;
  PROCESS_INFORMATION pi{};
  const bool hasSep = shell.find('\\') != std::string::npos ||
                      shell.find('/') != std::string::npos;
  BOOL started = FALSE;
  if (hasSep) {
    started = ::CreateProcessA(shell.c_str(), nullptr, nullptr, nullptr,
                               TRUE, 0, nullptr, nullptr, &si, &pi);
  } else {
    std::string cmd = shell;
    started = ::CreateProcessA(nullptr, cmd.data(), nullptr, nullptr,
                               TRUE, 0, nullptr, nullptr, &si, &pi);
  }
  if (!started) {
    std::signal(SIGINT, prevSigInt);
    return -1;
  }
  ::WaitForSingleObject(pi.hProcess, INFINITE);
  DWORD exitCode = 0;
  ::GetExitCodeProcess(pi.hProcess, &exitCode);
  ::CloseHandle(pi.hThread);
  ::CloseHandle(pi.hProcess);
  std::signal(SIGINT, prevSigInt);
  return static_cast<int>(exitCode);
#else
  ::execl(shell.c_str(), shell.c_str(), static_cast<char*>(nullptr));
  return -1;
#endif
}

#ifdef _WIN32
int readConsoleUtf8(void* hIn, std::string& dst, std::uint16_t& highSurrogate,
                    int waitMs, bool* resized, void* cancelEvent) {
  if (!dst.empty()) return 1;
  HANDLE inHandle = static_cast<HANDLE>(hIn);
  if (inHandle == INVALID_HANDLE_VALUE || inHandle == nullptr) return -1;

  const bool bounded = waitMs > 0;
  const auto deadline = bounded
    ? std::chrono::steady_clock::now() + std::chrono::milliseconds(waitMs)
    : std::chrono::steady_clock::time_point::max();

  for (;;) {
    DWORD timeout = INFINITE;
    if (waitMs == 0) {
      timeout = 0;
    } else if (bounded) {
      auto remUs = std::chrono::duration_cast<std::chrono::microseconds>(
        deadline - std::chrono::steady_clock::now()).count();
      if (remUs <= 0) return 0;
      timeout = static_cast<DWORD>((remUs + 999) / 1000);
    }

    DWORD wr = WAIT_FAILED;
    if (cancelEvent != nullptr) {
      HANDLE waitHandles[2] = { static_cast<HANDLE>(cancelEvent), inHandle };
      wr = ::WaitForMultipleObjects(2, waitHandles, FALSE, timeout);
      if (wr == WAIT_TIMEOUT) return 0;
      if (wr != WAIT_OBJECT_0 + 1) return -1;
    } else {
      wr = ::WaitForSingleObject(inHandle, timeout);
      if (wr == WAIT_TIMEOUT) return 0;
      if (wr != WAIT_OBJECT_0) return -1;
    }

    INPUT_RECORD recs[32];
    DWORD count = 0;
    if (!::ReadConsoleInputW(inHandle, recs, 32, &count) || count == 0) return -1;

    bool sawResize = false;
    for (DWORD i = 0; i < count; ++i) {
      if (recs[i].EventType == WINDOW_BUFFER_SIZE_EVENT) {
        sawResize = true;
        if (resized) *resized = true;
        continue;
      }
      if (recs[i].EventType != KEY_EVENT) continue;
      const KEY_EVENT_RECORD& ke = recs[i].Event.KeyEvent;
      if (!ke.bKeyDown) continue;
      const std::uint16_t ch = static_cast<std::uint16_t>(ke.uChar.UnicodeChar);
      if (ch == 0) continue;
      const WORD rep = ke.wRepeatCount > 0 ? ke.wRepeatCount : 1;
      for (WORD r = 0; r < rep; ++r) {
        if (ch >= 0xD800 && ch <= 0xDBFF) {
          highSurrogate = ch;
        } else if (ch >= 0xDC00 && ch <= 0xDFFF && highSurrogate != 0) {
          std::uint32_t cp =
            0x10000u +
            ((static_cast<std::uint32_t>(highSurrogate - 0xD800u)) << 10) +
            static_cast<std::uint32_t>(ch - 0xDC00u);
          highSurrogate = 0;
          appendUtf8(dst, cp);
        } else {
          highSurrogate = 0;
          appendUtf8(dst, ch);
        }
      }
    }

    if (!dst.empty()) return 1;
    if (sawResize) return -2;
    if (waitMs == 0) return 0;
  }
}
#endif

}  // namespace ces::platform
