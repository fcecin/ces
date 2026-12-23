// platform.h — small OS abstraction layer for cesh (POSIX + Windows).
//
// Keeps terminal detection, Windows UTF-8/VT console setup, binary stdio mode,
// home directory lookup, secret prompts, raw fd I/O, atomic file replace, and
// subshell launch in one place so the rest of cesh stays clean and portable
// across Linux, macOS, BSD/Unix, and Windows (MSVC and MinGW-w64).

#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <system_error>

namespace ces::platform {

// Terminal detection (fd 0 / fd 1). Returns false while ScopedStdioCapture
// has redirected std::cin/std::cout in-process (e.g. ceshCapture).
bool isStdinTty();
bool isStdoutTty();

// Marks std::cin/std::cout as captured on this thread so isStdinTty(),
// isStdoutTty(), stdoutSupportsAnsi(), and setStdin/StdoutBinary() leave the
// real process descriptors untouched during ceshCapture().
class ScopedStdioCapture {
public:
  ScopedStdioCapture();
  ~ScopedStdioCapture();
  ScopedStdioCapture(const ScopedStdioCapture&) = delete;
  ScopedStdioCapture& operator=(const ScopedStdioCapture&) = delete;
private:
  bool prev_;
};

// True during a ScopedStdioCapture on this thread.
bool isStdioCaptured();

// True when stdout is a terminal that renders ANSI/VT escape sequences.
// On Windows, enables UTF-8 output and ENABLE_VIRTUAL_TERMINAL_PROCESSING.
bool stdoutSupportsAnsi();

// One-time console setup for the standalone cesh binary (UTF-8 + VT on
// Windows; no-op on POSIX).
void initConsole();

// Switch stdin / stdout to binary mode when they are pipes or redirected files
// (no-op on POSIX and during ScopedStdioCapture; prevents CRLF mangling and
// Ctrl-Z truncation on Windows).
void setStdinBinary();
void setStdoutBinary();

// Switch both stdin and stdout to binary mode unconditionally (`cesh dial`).
void setStdioRawBinary();

// Current user's home directory, or "" when unset.
// Checks HOME first (POSIX, MSYS2/Git Bash, tests), then Windows USERPROFILE
// and HOMEDRIVE+HOMEPATH.
std::string homeDir();

// Read one line from stdin with echo disabled when stdin is a terminal.
std::string readSecretLine(const std::string& prompt);

// Raw unbuffered stdin / stdout I/O (retrying EINTR on POSIX).
std::ptrdiff_t readStdinRaw(void* buf, std::size_t len);
bool writeAllStdoutRaw(const void* buf, std::size_t len);

// True when stdout is a pipe or a socket and nobody reads it any more. False
// for a file, a device and an open terminal, and always on Windows.
bool stdoutReaderGone();

// Replace `dst` with `tmp` (overwriting an existing `dst` reliably on both
// POSIX and Windows/MinGW-w64).
bool replaceFileAtomic(const std::filesystem::path& tmp,
                       const std::filesystem::path& dst,
                       std::error_code& ec);

// Preferred interactive shell path for `cesh bootstrap`.
std::string defaultShell();

// Command a user can paste into their current shell to set `name=value`.
std::string envExportHint(const std::string& name, const std::string& value);

// Launch `shell` interactively with `envName=envVal` in its environment.
// On POSIX, replaces the current process via execl (returns -1 only on error).
// On Windows, runs the subshell synchronously while ignoring SIGINT in the
// parent and returns its exit code (or -1 if launching failed).
int runInteractiveShellWithEnv(const std::string& shell,
                               const std::string& envName,
                               const std::string& envVal);

#ifdef _WIN32
// Read UTF-8 bytes from a Windows console input handle via ReadConsoleInputW,
// preserving split UTF-16 surrogate pairs in `highSurrogate`.
//   waitMs < 0 : wait indefinitely (or until `cancelEvent` is signaled)
//   waitMs == 0: non-blocking poll
//   waitMs > 0 : bounded wait in milliseconds
// Returns 1 if bytes were appended to `dst`, 0 on timeout, -2 if only a
// WINDOW_BUFFER_SIZE_EVENT arrived, -1 on cancel/error.
int readConsoleUtf8(void* hIn, std::string& dst, std::uint16_t& highSurrogate,
                    int waitMs, bool* resized = nullptr,
                    void* cancelEvent = nullptr);
#endif

}  // namespace ces::platform
