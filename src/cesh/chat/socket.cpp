#include "chat/socket.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#if __has_include(<afunix.h>)
#include <afunix.h>
#else
struct sockaddr_un {
  ADDRESS_FAMILY sun_family;
  char sun_path[108];
};
#endif
#ifndef IO_REPARSE_TAG_AF_UNIX
#define IO_REPARSE_TAG_AF_UNIX 0x80000023UL
#endif
#else
#include <csignal>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#endif

#include <ces/util/fileperm.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <system_error>

namespace ces::chat {

std::string escapeEvent(const std::string& s) {
  std::string o;
  o.reserve(s.size());
  for (char c : s) {
    if (c == '\\') o += "\\\\";
    else if (c == '\n') o += "\\n";
    else if (c == '\r') continue;
    else o += c;
  }
  return o;
}

std::string unescapeEvent(const std::string& s) {
  std::string o;
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '\\' && i + 1 < s.size()) {
      char n = s[++i];
      o += n == 'n' ? '\n' : n;
    } else {
      o += s[i];
    }
  }
  return o;
}

namespace {

constexpr std::intptr_t kInvalidSock = -1;

#ifdef _WIN32

bool ensureWinsock() {
  static const bool ok = [] {
    WSADATA wsa{};
    return ::WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
  }();
  return ok;
}

SOCKET toNative(std::intptr_t s) { return static_cast<SOCKET>(s); }

std::intptr_t fromNative(SOCKET s) {
  return s == INVALID_SOCKET ? kInvalidSock : static_cast<std::intptr_t>(s);
}

void closeSock(std::intptr_t s) {
  if (s != kInvalidSock) ::closesocket(toNative(s));
}

std::string lastSockError() {
  return std::system_category().message(::WSAGetLastError());
}

std::intptr_t createUnixSocket() {
  if (!ensureWinsock()) return kInvalidSock;
  return fromNative(::socket(AF_UNIX, SOCK_STREAM, 0));
}

std::intptr_t acceptUnixSocket(std::intptr_t listenFd) {
  return fromNative(::accept(toNative(listenFd), nullptr, nullptr));
}

#else

void closeSock(std::intptr_t s) {
  if (s >= 0) ::close(static_cast<int>(s));
}

std::string lastSockError() { return std::strerror(errno); }

void setCloExec(int fd) {
  int flags = ::fcntl(fd, F_GETFD);
  if (flags >= 0) ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
}

void configureSocket(std::intptr_t s) {
#ifdef SO_NOSIGPIPE
  int one = 1;
  ::setsockopt(static_cast<int>(s), SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#elif !defined(MSG_NOSIGNAL)
  static const bool ignored = [] {
    std::signal(SIGPIPE, SIG_IGN);
    return true;
  }();
  (void)ignored;
#else
  (void)s;
#endif
}

std::intptr_t createUnixSocket() {
#if defined(SOCK_CLOEXEC) && !defined(__APPLE__)
  int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
  int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd >= 0) setCloExec(fd);
#endif
  if (fd >= 0) configureSocket(fd);
  return fd;
}

std::intptr_t acceptUnixSocket(std::intptr_t listenFd) {
#if defined(__linux__) && defined(SOCK_CLOEXEC)
  int fd = ::accept4(static_cast<int>(listenFd), nullptr, nullptr, SOCK_CLOEXEC);
#else
  int fd = ::accept(static_cast<int>(listenFd), nullptr, nullptr);
  if (fd >= 0) setCloExec(fd);
#endif
  if (fd >= 0) configureSocket(fd);
  return fd;
}

#endif  // _WIN32

bool socketAddress(const std::string& path, sockaddr_un& a, std::string& err) {
  std::memset(&a, 0, sizeof a);
  a.sun_family = AF_UNIX;
  if (path.empty() || path.size() >= sizeof(a.sun_path)) {
    err = "socket path is empty or too long: " + path;
    return false;
  }
  std::memcpy(a.sun_path, path.c_str(), path.size());
  return true;
}

// The directory of the sockets that connectTo takes; empty: any.
std::string g_socketDir;

bool underSocketDir(const std::string& path) {
  if (g_socketDir.empty()) return true;
  std::error_code ec;
  const std::filesystem::path p = std::filesystem::weakly_canonical(path, ec);
  if (ec) return false;
  const std::filesystem::path d(g_socketDir);
  return std::mismatch(d.begin(), d.end(), p.begin(), p.end()).first == d.end();
}

std::intptr_t connectTo(const std::string& path) {
  sockaddr_un a;
  std::string err;
  if (!underSocketDir(path) || !socketAddress(path, a, err)) return kInvalidSock;
  std::intptr_t fd = createUnixSocket();
  if (fd == kInvalidSock) return kInvalidSock;
#ifdef _WIN32
  int rc = ::connect(toNative(fd), reinterpret_cast<sockaddr*>(&a),
                     static_cast<int>(sizeof a));
#else
  int rc = ::connect(static_cast<int>(fd), reinterpret_cast<sockaddr*>(&a),
                     static_cast<socklen_t>(sizeof a));
#endif
  if (rc != 0) {
    closeSock(fd);
    return kInvalidSock;
  }
  return fd;
}

bool writeAll(std::intptr_t fd, const std::string& s) {
  size_t off = 0;
  while (off < s.size()) {
#ifdef _WIN32
    int chunk = static_cast<int>(std::min<size_t>(s.size() - off, 1u << 20));
    int n = ::send(toNative(fd), s.data() + off, chunk, 0);
    if (n == SOCKET_ERROR) {
      if (::WSAGetLastError() == WSAEINTR) continue;
      return false;
    }
    if (n <= 0) return false;
    off += static_cast<size_t>(n);
#else
#ifdef MSG_NOSIGNAL
    constexpr int kFlags = MSG_NOSIGNAL;
#else
    constexpr int kFlags = 0;
#endif
    ssize_t n = ::send(static_cast<int>(fd), s.data() + off, s.size() - off, kFlags);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return false;
    off += static_cast<size_t>(n);
#endif
  }
  return true;
}

std::ptrdiff_t readSome(std::intptr_t fd, char* buf, size_t len) {
  for (;;) {
#ifdef _WIN32
    int n = ::recv(toNative(fd), buf, static_cast<int>(len), 0);
    if (n == SOCKET_ERROR) {
      if (::WSAGetLastError() == WSAEINTR) continue;
      return -1;
    }
    return static_cast<std::ptrdiff_t>(n);
#else
    ssize_t n = ::recv(static_cast<int>(fd), buf, len, 0);
    if (n < 0 && errno == EINTR) continue;
    return static_cast<std::ptrdiff_t>(n);
#endif
  }
}

void removeSocketFile(const std::string& path) {
  if (path.empty()) return;
#ifdef _WIN32
  ::DeleteFileW(std::filesystem::path(path).c_str());
#else
  ::unlink(path.c_str());
#endif
}

}  // namespace

ChatSocket::~ChatSocket() {
  if (conn_ != kInvalidSock) closeSock(conn_);
  if (listenFd_ != kInvalidSock) {
    closeSock(listenFd_);
    removeSocketFile(path_);
  }
}

bool ChatSocket::listen(const std::string& path, std::string& err) {
  sockaddr_un a;
  if (!socketAddress(path, a, err)) return false;

#ifdef _WIN32
  const std::filesystem::path fsPath(path);
  // Open with FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS instead
  // of FindFirstFileW so '*' / '?' in `path` are never treated as wildcards.
  HANDLE probeH = ::CreateFileW(
    fsPath.c_str(), FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    nullptr, OPEN_EXISTING,
    FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
    nullptr);
  if (probeH != INVALID_HANDLE_VALUE) {
    FILE_ATTRIBUTE_TAG_INFO tagInfo{};
    const BOOL gotInfo = ::GetFileInformationByHandleEx(
      probeH, FileAttributeTagInfo, &tagInfo, sizeof tagInfo);
    ::CloseHandle(probeH);
    const bool isAfUnix =
      gotInfo &&
      (tagInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 &&
      tagInfo.ReparseTag == IO_REPARSE_TAG_AF_UNIX;
    if (!isAfUnix) {
      err = path + " exists and is not a socket";
      return false;
    }
    std::intptr_t probe = connectTo(path);
    if (probe != kInvalidSock) {
      closeSock(probe);
      err = "a chat already listens on " + path;
      return false;
    }
    ::DeleteFileW(fsPath.c_str());  // stale: no process serves it
  } else {
    const DWORD le = ::GetLastError();
    if (le != ERROR_FILE_NOT_FOUND && le != ERROR_PATH_NOT_FOUND) {
      // Path exists but we could not inspect attributes; refuse to unlink.
      err = path + " exists and is not a socket";
      return false;
    }
  }
#else
  struct stat st {};
  if (::lstat(path.c_str(), &st) == 0) {
    if (!S_ISSOCK(st.st_mode)) {
      err = path + " exists and is not a socket";
      return false;
    }
    std::intptr_t probe = connectTo(path);
    if (probe != kInvalidSock) {
      closeSock(probe);
      err = "a chat already listens on " + path;
      return false;
    }
    ::unlink(path.c_str());  // stale: no process serves it
  }
#endif

  listenFd_ = createUnixSocket();
  if (listenFd_ == kInvalidSock) {
    err = "socket: " + lastSockError();
    return false;
  }

#ifdef _WIN32
  int rc = ::bind(toNative(listenFd_), reinterpret_cast<sockaddr*>(&a),
                  static_cast<int>(sizeof a));
  if (rc != 0 || ::listen(toNative(listenFd_), 4) != 0) {
    err = "cannot listen on " + path + ": " + lastSockError();
    closeSock(listenFd_);
    listenFd_ = kInvalidSock;
    return false;
  }
  std::string permErr = ces::setSecurePermission(fsPath);
  if (!permErr.empty()) {
    err = "cannot secure socket " + path + ": " + permErr;
    closeSock(listenFd_);
    listenFd_ = kInvalidSock;
    removeSocketFile(path);
    return false;
  }
#else
  mode_t old = ::umask(0177);  // the socket file is owner-only from birth
  int rc = ::bind(static_cast<int>(listenFd_), reinterpret_cast<sockaddr*>(&a),
                  static_cast<socklen_t>(sizeof a));
  ::umask(old);
  if (rc != 0 || ::listen(static_cast<int>(listenFd_), 4) != 0) {
    err = "cannot listen on " + path + ": " + lastSockError();
    closeSock(listenFd_);
    listenFd_ = kInvalidSock;
    return false;
  }
  ::chmod(path.c_str(), 0600);
#endif
  path_ = path;
  return true;
}

bool ChatSocket::next(std::string& line) {
  for (;;) {
    auto nl = in_.find('\n');
    if (nl != std::string::npos) {
      line = in_.substr(0, nl);
      if (!line.empty() && line.back() == '\r') line.pop_back();
      in_.erase(0, nl + 1);
      return true;
    }
    if (conn_ == kInvalidSock) {
      conn_ = acceptUnixSocket(listenFd_);
      if (conn_ == kInvalidSock) {
#ifdef _WIN32
        if (::WSAGetLastError() == WSAEINTR) continue;
#else
        if (errno == EINTR) continue;
#endif
        return false;
      }
      in_.clear();
      continue;
    }
    char buf[4096];
    std::ptrdiff_t n = readSome(conn_, buf, sizeof buf);
    if (n <= 0) {  // the client left; a message without a newline still counts
      closeSock(conn_);
      conn_ = kInvalidSock;
      if (!in_.empty()) {
        line = in_;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        in_.clear();
        return true;
      }
      continue;
    }
    in_.append(buf, static_cast<size_t>(n));
  }
}

void ChatSocket::send(const std::string& type, const std::string& payload) {
  if (conn_ == kInvalidSock) return;
  std::string l = type;
  if (!payload.empty()) l += " " + escapeEvent(payload);
  l += "\n";
  if (!writeAll(conn_, l)) {
    closeSock(conn_);
    conn_ = kInvalidSock;
  }
}

void limitSocketsTo(const std::string& dir) {
  std::error_code ec;
  g_socketDir = std::filesystem::weakly_canonical(dir, ec).string();
  if (ec) g_socketDir = dir;
}

int chatClient(const std::string& path, const std::string& message) {
  // One call sends one message, and a line break ends a message. A break in the
  // text goes as "\n": else the rest is another message, and "yes" an answer.
  std::string wire;
  for (char c : message) {
    if (c == '\n') wire += "\\n";
    else if (c != '\r') wire += c;
  }
  std::intptr_t fd = connectTo(path);
  if (fd == kInvalidSock) {
    std::cerr << "Error: no chat listens on " << path << " (start one with cesh chat --listen "
              << path << ")\n";
    return 1;
  }
  if (!writeAll(fd, wire + "\n")) {
    closeSock(fd);
    std::cerr << "Error: cannot send to " << path << "\n";
    return 1;
  }
  std::string in;
  char buf[4096];
  int rc = 0;
  bool finished = false;  // saw an event after which the chat waits
  for (;;) {
    auto nl = in.find('\n');
    if (nl == std::string::npos) {
      std::ptrdiff_t n = readSome(fd, buf, sizeof buf);
      if (n <= 0) break;
      in.append(buf, static_cast<size_t>(n));
      continue;
    }
    std::string line = in.substr(0, nl);
    if (!line.empty() && line.back() == '\r') line.pop_back();
    in.erase(0, nl + 1);
    std::cout << line << "\n" << std::flush;
    std::string type = line.substr(0, line.find(' '));
    if (type == "error") rc = 1;
    if (type == "done" || type == "ask" || type == "ask-secret" || type == "bye" || type == "error") {
      finished = true;
      break;
    }
  }
  closeSock(fd);
  if (!finished) {
    std::cerr << "Error: the chat closed the connection before the end of the turn\n";
    return 1;
  }
  return rc;
}

}  // namespace ces::chat
