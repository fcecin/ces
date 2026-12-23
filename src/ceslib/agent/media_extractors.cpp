#include <ces/agent/media_extractors.h>

#include "util.h"

#include <minx/blog.h>

#include <cryptopp/filters.h>
#include <cryptopp/gzip.h>
#include <cryptopp/zinflate.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <limits>
#include <poll.h>
#include <span>
#include <sstream>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif

LOG_MODULE("agent");

namespace ces::agent {

namespace json = boost::json;

TempWorkDir::TempWorkDir() {
  char tmpl[] = "/tmp/ces_agent_ext_XXXXXX";
  char* res = ::mkdtemp(tmpl);
  if (res) {
    ::chmod(res, 0700);
    dir = res;
  }
}

TempWorkDir::~TempWorkDir() {
  if (!dir.empty()) {
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
  }
}

bool writeBytesFile(const std::filesystem::path& p, const ces::Bytes& data) {
  std::ofstream f(p, std::ios::binary | std::ios::trunc);
  if (!f) return false;
  if (!data.empty())
    f.write(reinterpret_cast<const char*>(data.data()),
            static_cast<std::streamsize>(data.size()));
  f.flush();
  return static_cast<bool>(f);
}

namespace {

std::string findTrustedTool(const char* name) {
  static constexpr const char* kDirs[] = {"/usr/bin", "/bin", "/usr/local/bin"};
  for (const char* dir : kDirs) {
    std::string p = std::string(dir) + "/" + name;
    struct stat st{};
    if (::stat(p.c_str(), &st) == 0 && S_ISREG(st.st_mode) &&
        ::access(p.c_str(), X_OK) == 0) {
      return p;
    }
  }
  return {};
}

bool clamdSocketExists() {
  static constexpr const char* kSocks[] = {
      "/run/clamav/clamd.ctl",
      "/var/run/clamav/clamd.ctl",
  };
  for (const char* s : kSocks) {
    struct stat st{};
    if (::stat(s, &st) == 0 && S_ISSOCK(st.st_mode) &&
        ::access(s, R_OK | W_OK) == 0)
      return true;
  }
  return false;
}

bool readBytesFile(const std::filesystem::path& p, ces::Bytes& out,
                   size_t maxBytes) {
  std::ifstream f(p, std::ios::binary | std::ios::ate);
  if (!f) return false;
  auto sz = f.tellg();
  if (sz <= 0 || static_cast<size_t>(sz) > maxBytes) return false;
  f.seekg(0);
  out.resize(static_cast<size_t>(sz));
  f.read(reinterpret_cast<char*>(out.data()), sz);
  return static_cast<bool>(f);
}

struct SubprocResult {
  bool launched = false;
  bool timedOut = false;
  int exitCode = -1;
  ces::Bytes out;
};

// Strictly sandboxed subprocess runner:
//   - Direct execv on absolute binary path (NEVER /bin/sh)
//   - Pre-fork argv construction (zero heap allocation after fork)
//   - RLIMIT_AS, RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_NOFILE, PR_SET_PDEATHSIG
//   - SYS_close_range fd hygiene + bounded stdout capture + wall-clock SIGKILL
SubprocResult runSandboxedTool(const std::string& absBin,
                               const std::vector<std::string>& args,
                               int timeoutMs, size_t maxStdoutBytes,
                               uint64_t memLimitBytes = 1024ULL * 1024 * 1024) {
  SubprocResult res;
  if (absBin.empty() || absBin[0] != '/') return res;

  std::vector<std::string> owned;
  owned.reserve(args.size() + 1);
  owned.push_back(absBin);
  for (const auto& a : args) owned.push_back(a);
  std::vector<char*> argv;
  argv.reserve(owned.size() + 1);
  for (auto& s : owned) argv.push_back(s.data());
  argv.push_back(nullptr);
  const long maxFd = ::sysconf(_SC_OPEN_MAX);
  const int closeHi = (maxFd > 3 && maxFd <= 65536) ? static_cast<int>(maxFd) : 4096;
  const rlim_t cpuSecs =
      static_cast<rlim_t>(std::max(10, (timeoutMs + 999) / 1000 + 2));

  int pipeFd[2];
#ifdef __linux__
  if (::pipe2(pipeFd, O_CLOEXEC) != 0) return res;
#else
  if (::pipe(pipeFd) != 0) return res;
  ::fcntl(pipeFd[0], F_SETFD, FD_CLOEXEC);
  ::fcntl(pipeFd[1], F_SETFD, FD_CLOEXEC);
#endif

  const pid_t parentPid = ::getpid();
  pid_t pid = ::fork();
  if (pid < 0) {
    ::close(pipeFd[0]);
    ::close(pipeFd[1]);
    return res;
  }
  if (pid == 0) {
#ifdef __linux__
    ::prctl(PR_SET_PDEATHSIG, SIGTERM);
    if (::getppid() != parentPid) ::_exit(127);
#else
    (void)parentPid;
#endif
    ::close(pipeFd[0]);
    // Redirect stdout first so opening /dev/null or dup2(0/2) can never
    // clobber pipeFd[1] when stdin/stderr were closed in a daemonized parent.
    if (pipeFd[1] != STDOUT_FILENO) {
      ::dup2(pipeFd[1], STDOUT_FILENO);
      ::close(pipeFd[1]);
    }
    int devNull = ::open("/dev/null", O_RDWR);
    if (devNull >= 0) {
      if (devNull != STDIN_FILENO) ::dup2(devNull, STDIN_FILENO);
      if (devNull != STDERR_FILENO) ::dup2(devNull, STDERR_FILENO);
      if (devNull > 2) ::close(devNull);
    }
#if defined(__linux__) && defined(SYS_close_range)
    if (::syscall(SYS_close_range, 3u, ~0u, 0u) != 0) {
      for (int fd = 3; fd < closeHi; ++fd) ::close(fd);
    }
#else
    for (int fd = 3; fd < closeHi; ++fd) ::close(fd);
#endif

    rlimit rl{};
    rl.rlim_cur = rl.rlim_max = memLimitBytes;
    ::setrlimit(RLIMIT_AS, &rl);
    rl.rlim_cur = rl.rlim_max = cpuSecs;
    ::setrlimit(RLIMIT_CPU, &rl);
    rl.rlim_cur = rl.rlim_max = 32ULL * 1024 * 1024;
    ::setrlimit(RLIMIT_FSIZE, &rl);
    rl.rlim_cur = rl.rlim_max = 64;
    ::setrlimit(RLIMIT_NOFILE, &rl);

    ::execv(owned[0].c_str(), argv.data());
    ::_exit(127);
  }

  ::close(pipeFd[1]);
  res.launched = true;

  int flags = ::fcntl(pipeFd[0], F_GETFL, 0);
  if (flags >= 0) ::fcntl(pipeFd[0], F_SETFL, flags | O_NONBLOCK);

  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
  bool pipeOpen = true;
  bool exited = false;
  int status = 0;
  char buf[8192];

  while (pipeOpen || !exited) {
    if (pipeOpen) {
      pollfd pfd{pipeFd[0], POLLIN, 0};
      auto now = std::chrono::steady_clock::now();
      int remMs = static_cast<int>(
          std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
              .count());
      if (remMs <= 0) {
        res.timedOut = true;
        break;
      }
      int pr = ::poll(&pfd, 1, std::min(remMs, 50));
      if (pr > 0) {
        for (;;) {
          ssize_t n = ::read(pipeFd[0], buf, sizeof(buf));
          if (n > 0) {
            size_t take = std::min<size_t>(
                static_cast<size_t>(n),
                maxStdoutBytes > res.out.size() ? maxStdoutBytes - res.out.size()
                                                : 0);
            if (take > 0)
              res.out.insert(res.out.end(),
                             reinterpret_cast<const uint8_t*>(buf),
                             reinterpret_cast<const uint8_t*>(buf) + take);
          } else if (n == 0) {
            pipeOpen = false;
            break;
          } else {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            pipeOpen = false;
            break;
          }
        }
      }
    } else {
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    if (!exited) {
      pid_t w = ::waitpid(pid, &status, WNOHANG);
      if (w == pid) exited = true;
    }
    if (std::chrono::steady_clock::now() >= deadline) {
      res.timedOut = true;
      break;
    }
  }

  ::close(pipeFd[0]);
  if (!exited) {
    ::kill(pid, SIGKILL);
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  }
  if (!res.timedOut && WIFEXITED(status)) {
    res.exitCode = WEXITSTATUS(status);
  }
  return res;
}

const char* extForKind(const std::string& kind) {
  if (kind == "png") return ".png";
  if (kind == "jpeg") return ".jpg";
  if (kind == "gif") return ".gif";
  if (kind == "webp") return ".webp";
  if (kind == "bmp") return ".bmp";
  if (kind == "tiff") return ".tiff";
  if (kind == "mp4") return ".mp4";
  if (kind == "webm") return ".webm";
  if (kind == "mkv") return ".mkv";
  if (kind == "mov") return ".mov";
  if (kind == "avi") return ".avi";
  if (kind == "pdf") return ".pdf";
  return ".bin";
}

uint16_t readLe16(const uint8_t* p) {
  return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t readLe32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

struct BoundedBytesSink : CryptoPP::Bufferless<CryptoPP::Sink> {
  ces::Bytes& out;
  size_t maxOut;
  size_t inLen;
  bool& bomb;
  bool& truncated;
  BoundedBytesSink(ces::Bytes& o, size_t m, size_t inL, bool& b, bool& tr)
      : out(o), maxOut(m), inLen(inL), bomb(b), truncated(tr) {}
  size_t Put2(const CryptoPP::byte* inString, size_t length, int,
              bool) override {
    if (length == 0) return 0;
    const size_t nextSz = out.size() + length;
    if (nextSz > maxOut) {
      // Too much to look at: a bomb, or only a large file.
      (nextSz / std::max<size_t>(inLen, 1) > 100 ? bomb : truncated) = true;
      throw std::overflow_error("decompression size cap");
    }
    out.insert(out.end(), inString, inString + length);
    return 0;
  }
};

template <typename FilterT>
bool decompressBounded(const uint8_t* inData, size_t inLen, size_t maxOutBytes,
                       ces::Bytes& out, bool& outBomb, bool& outTruncated) {
  out.clear();
  outBomb = false;
  outTruncated = false;
  try {
    FilterT filter(
        new BoundedBytesSink(out, maxOutBytes, inLen, outBomb, outTruncated));
    constexpr size_t kStep = 4096;
    for (size_t off = 0; off < inLen; off += kStep) {
      size_t n = std::min(kStep, inLen - off);
      filter.Put(inData + off, n);
    }
    filter.MessageEnd();
    return true;
  } catch (...) {
    out.clear();
    return false;
  }
}

}  // namespace

ToolCapabilities probeTools() {
  ToolCapabilities t;
  t.ffmpeg = findTrustedTool("ffmpeg");
  t.ffprobe = findTrustedTool("ffprobe");
  t.pdftotext = findTrustedTool("pdftotext");
  t.pdftoppm = findTrustedTool("pdftoppm");
  t.clamdscan = findTrustedTool("clamdscan");
  t.clamscan = findTrustedTool("clamscan");
  t.clamdSocketReady = clamdSocketExists();
  return t;
}

json::object ToolCapabilities::toJson(bool visionEnabled) const {
  json::object o;
  o["zip_builtin"] = true;
  o["vision_inline"] = visionEnabled;
  o["ffmpeg"] = hasFfmpeg();
  o["ffprobe"] = !ffprobe.empty();
  o["pdftotext"] = hasPdfText();
  o["pdftoppm"] = hasPdfRender();
  o["clamav"] = hasClamAv();
  o["clamd_fast"] = (!clamdscan.empty() && clamdSocketReady);
  o["summary"] = summary(visionEnabled);
  return o;
}

std::string ToolCapabilities::summary(bool visionEnabled) const {
  std::ostringstream o;
  o << "zip:builtin";
  o << " · vision:" << (visionEnabled ? "on" : "off");
  o << " · video/resize:" << (hasFfmpeg() ? "ffmpeg" : "off");
  o << " · pdf:" << ((hasPdfText() || hasPdfRender()) ? "poppler" : "off");
  o << " · av:"
    << ((!clamdscan.empty() && clamdSocketReady)
            ? "clamd"
            : (!clamscan.empty() ? "clamscan" : "off"));
  return o.str();
}

ces::Bytes resizeImageWithFfmpeg(const ToolCapabilities& tools,
                                 const ces::Bytes& rawBytes,
                                 const std::string& fileKind,
                                 uint32_t maxDim) {
  ces::Bytes jpeg;
  if (!tools.hasFfmpeg() || rawBytes.empty()) return jpeg;
  TempWorkDir tmp;
  if (!tmp.ok()) return jpeg;
  auto inPath = tmp.dir / (std::string("in") + extForKind(fileKind));
  if (!writeBytesFile(inPath, rawBytes)) return jpeg;
  auto outPath = tmp.dir / "out.jpg";
  std::vector<std::string> args = {
      "-nostdin", "-hide_banner", "-loglevel", "error", "-y",
      "-threads", "2",            "-filter_threads", "2",
      "-i",       inPath.string(),
      "-vf",
      "scale='min(" + std::to_string(maxDim) + ",iw)':'min(" +
          std::to_string(maxDim) + ",ih)':force_original_aspect_ratio=decrease",
      "-frames:v", "1", "-q:v", "4", outPath.string()};
  auto r = runSandboxedTool(tools.ffmpeg, args, /*timeoutMs=*/12000,
                            /*maxStdoutBytes=*/1024,
                            /*memLimitBytes=*/2048ULL * 1024 * 1024);
  if (r.launched && !r.timedOut && r.exitCode == 0)
    readBytesFile(outPath, jpeg, 4u * 1024 * 1024);
  return jpeg;
}

namespace {

// The pictures of a GIF, counted up to 2.
int gifPictures(const ces::Bytes& gif) {
  const size_t n = gif.size();
  if (n < 13) return 0;
  size_t p = 13;                                    // header, screen
  if (gif[10] & 0x80) p += size_t{3} << ((gif[10] & 7) + 1);   // colours
  auto skipData = [&] {                             // blocks up to the empty one
    while (p < n && gif[p] != 0) p += size_t{1} + gif[p];
    ++p;
  };
  int pictures = 0;
  while (p < n && pictures < 2) {
    if (gif[p] == 0x21) {                           // extension
      p += 2;
      skipData();
    } else if (gif[p] == 0x2C) {                    // picture
      ++pictures;
      if (p + 10 > n) break;
      const uint8_t flags = gif[p + 9];
      p += 10;
      if (flags & 0x80) p += size_t{3} << ((flags & 7) + 1);   // own colours
      ++p;                                          // code size
      skipData();
    } else {
      break;                                        // end, or not a GIF
    }
  }
  return pictures;
}

bool isAnimatedPng(const ces::Bytes& png) {
  bool animated = false;
  for (size_t p = 8; p + 12 <= png.size();) {
    const auto size = ces::Buffer::peek<uint32_t>(png.data() + p);
    const std::string_view type(reinterpret_cast<const char*>(png.data()) + p + 4, 4);
    if (type == "acTL") animated = true;
    if (type == "IDAT" && !animated) return false;   // a later acTL does not count
    if (type == "fdAT") return animated;
    if (size > png.size() - p - 12) return false;
    p += size_t{12} + size;
  }
  return false;
}

struct WebpPicture {
  std::span<const uint8_t> size;     // its width and its height
  std::span<const uint8_t> chunks;
  uint32_t ms;
};

// The pictures of an animated WebP. A still one has none here.
std::vector<WebpPicture> webpPictures(const ces::Bytes& webp) {
  std::vector<WebpPicture> out;
  std::span<const uint8_t> left(webp);
  left = left.subspan(std::min<size_t>(12, left.size()));
  while (left.size() >= 8) {
    const std::string_view type(reinterpret_cast<const char*>(left.data()), 4);
    const size_t size =
        std::min<size_t>(ces::Buffer::peekLE<uint32_t>(left.data() + 4), left.size() - 8);
    const auto body = left.subspan(8, size);
    if (type == "ANMF" && size >= 16 + 8) {   // its own fields, and the head of a chunk
      const uint32_t ms = body[12] | body[13] << 8 | body[14] << 16;
      out.push_back({body.subspan(6, 6), body.subspan(16), ms > 10 ? ms : 100});
    }
    left = left.subspan(std::min(left.size(), 8 + size + (size & 1)));
  }
  return out;
}

// ffmpeg reads no animated WebP. This gives at most six of its pictures, evenly spaced
// over its length, each one as a WebP of its own, which ffmpeg reads as a video.
ces::Bytes splitWebp(const ces::Bytes& webp) {
  const std::vector<WebpPicture> pictures = webpPictures(webp);
  uint64_t length = 0;
  for (const WebpPicture& pic : pictures) length += pic.ms;
  ces::Bytes out;
  const auto chunk = [&out](std::string_view type, size_t size) {
    out.insert(out.end(), type.begin(), type.end());
    ces::Buffer::putLE<uint32_t>(out, static_cast<uint32_t>(size));
  };
  uint64_t end = 0;
  uint64_t next = 0;   // the next one is at this sixth of the length
  for (const WebpPicture& pic : pictures) {
    end += pic.ms;
    if (pictures.size() > 6) {
      if (next * length >= end * 6) continue;
      while (next * length < end * 6) ++next;
    }
    const size_t odd = pic.chunks.size() & 1;
    const bool alpha = std::memcmp(pic.chunks.data(), "ALPH", 4) == 0;
    chunk("RIFF", 4 + (alpha ? 18 : 0) + pic.chunks.size() + odd);
    out.insert(out.end(), {'W', 'E', 'B', 'P'});
    if (alpha) {
      chunk("VP8X", 10);
      out.insert(out.end(), {0x10, 0, 0, 0});
      out.insert(out.end(), pic.size.begin(), pic.size.end());
    }
    out.insert(out.end(), pic.chunks.begin(), pic.chunks.end());
    out.insert(out.end(), odd, 0);
  }
  return out;
}

}  // namespace

bool isAnimation(const std::string& fileKind, const ces::Bytes& data) {
  if (fileKind == "gif") return gifPictures(data) > 1;
  if (fileKind == "png") return isAnimatedPng(data);
  return fileKind == "webp" && webpPictures(data).size() > 1;
}

VideoExtractResult extractVideoContactSheet(const ToolCapabilities& tools,
                                            const ces::Bytes& videoBytes,
                                            const std::string& fileKind) {
  VideoExtractResult out;
  if (!tools.hasFfmpeg()) {
    out.error = "ffmpeg not installed";
    return out;
  }
  if (videoBytes.empty()) {
    out.error = "empty video";
    return out;
  }
  TempWorkDir tmp;
  if (!tmp.ok()) {
    out.error = "temp dir failed";
    return out;
  }
  auto inPath = tmp.dir / (std::string("in") + extForKind(fileKind));
  auto sheetPath = tmp.dir / "sheet.jpg";
  if (!writeBytesFile(inPath, fileKind == "webp" ? splitWebp(videoBytes) : videoBytes)) {
    out.error = "write temp video failed";
    return out;
  }

  // The time of each picture. The length in the header can be wrong, and the recording
  // of a browser has none.
  size_t pictures = 0;
  double start = std::numeric_limits<double>::infinity(), end = -start;
  if (!tools.ffprobe.empty()) {
    const std::vector<std::string> pargs = {
        "-v", "error", "-select_streams", "v:0",
        "-show_entries", "packet=dts_time,duration_time",
        "-of", "csv=p=0", inPath.string()};
    const auto pr = runSandboxedTool(tools.ffprobe, pargs, 6000, 8u * 1024 * 1024);
    std::istringstream lines(std::string(pr.out.begin(), pr.out.end()));
    for (std::string line; std::getline(lines, line);) {
      double at = 0.0, length = 0.0;
      if (std::sscanf(line.c_str(), "%lf,%lf", &at, &length) > 0) {
        start = std::min(start, at);
        end = std::max(end, at + length);
      }
      ++pictures;
    }
  }
  if (end > start) out.durationSec = end - start;

  // Six pictures over the whole length, also of a clip that is shorter than a second.
  std::ostringstream vf;
  if (pictures == 0 || pictures > 6)
    vf << "fps="
       << (out.durationSec > 0.0 ? std::min(6.0 / out.durationSec, 1000.0) : 2.0) << ",";
  vf << "scale=512:340:force_original_aspect_ratio=decrease,"
        "pad=512:340:(ow-iw)/2:(oh-ih)/2:black:eval=frame,tile=3x2:nb_frames=6";

  std::vector<std::string> args = {
      "-nostdin", "-hide_banner", "-loglevel", "error", "-y",
      "-threads", "2",            "-filter_threads", "2",
      "-reinit_filter", "0",      // a new size of the pictures does not end the sheet
      "-i",       inPath.string(), "-an",      "-sn",
      "-vf",      vf.str(),        "-frames:v", "1",
      "-q:v",     "4",             sheetPath.string()};
  auto r = runSandboxedTool(tools.ffmpeg, args, /*timeoutMs=*/18000, 4096,
                            2048ULL * 1024 * 1024);
  if (r.launched && !r.timedOut && r.exitCode == 0 &&
      readBytesFile(sheetPath, out.contactSheetJpeg, 4u * 1024 * 1024)) {
    out.ok = true;
    out.frameCount = pictures == 0 ? 6 : std::min<size_t>(pictures, 6);
    return out;
  }

  std::vector<std::string> fargs = {
      "-nostdin", "-hide_banner", "-loglevel", "error", "-y",
      "-threads", "2",            "-filter_threads", "2",
      "-i",       inPath.string(), "-an",      "-sn",
      "-vf",      "scale='min(1280,iw)':'min(1280,ih)':force_original_aspect_ratio=decrease",
      "-frames:v", "1",            "-q:v",     "4",
      sheetPath.string()};
  auto r2 = runSandboxedTool(tools.ffmpeg, fargs, /*timeoutMs=*/15000, 4096,
                             2048ULL * 1024 * 1024);
  if (r2.launched && !r2.timedOut && r2.exitCode == 0 &&
      readBytesFile(sheetPath, out.contactSheetJpeg, 4u * 1024 * 1024)) {
    out.ok = true;
    out.frameCount = 1;
    return out;
  }
  out.error = (r.timedOut || r2.timedOut) ? "ffmpeg timed out"
                                          : "ffmpeg frame extraction failed";
  return out;
}

PdfExtractResult extractPdfFromPath(const ToolCapabilities& tools,
                                    const std::filesystem::path& inPath,
                                    const std::filesystem::path& workDir,
                                    size_t maxTextBytes, bool renderPages) {
  PdfExtractResult out;
  if (!tools.hasPdfText() && !(renderPages && tools.hasPdfRender())) {
    out.error = "poppler-utils (pdftotext/pdftoppm) not installed";
    return out;
  }

  if (tools.hasPdfText()) {
    std::vector<std::string> args = {
        "-enc", "UTF-8", "-f", "1", "-l", "20", inPath.string(), "-"};
    auto r = runSandboxedTool(tools.pdftotext, args, /*timeoutMs=*/10000,
                              maxTextBytes);
    if (r.launched && !r.timedOut && r.exitCode == 0) {
      out.text.assign(r.out.begin(), r.out.end());
      out.ok = true;
    }
  }

  if (renderPages && tools.hasPdfRender()) {
    auto prefix = workDir / "pg";
    std::vector<std::string> args = {
        "-jpeg", "-scale-to", "1024", "-f", "1", "-l", "4",
        inPath.string(), prefix.string()};
    auto r = runSandboxedTool(tools.pdftoppm, args, /*timeoutMs=*/15000, 4096);
    if (r.launched && !r.timedOut && r.exitCode == 0) {
      std::vector<std::filesystem::path> pages;
      std::error_code ec;
      for (const auto& e : std::filesystem::directory_iterator(workDir, ec)) {
        auto fn = e.path().filename().string();
        if (fn.rfind("pg-", 0) == 0 && fn.size() > 4 &&
            fn.substr(fn.size() - 4) == ".jpg") {
          pages.push_back(e.path());
        }
      }
      std::sort(pages.begin(), pages.end());
      out.renderedPages = static_cast<uint32_t>(pages.size());

      if (pages.size() == 1) {
        if (readBytesFile(pages[0], out.pagesJpeg, 4u * 1024 * 1024))
          out.ok = true;
      } else if (pages.size() >= 2 && tools.hasFfmpeg()) {
        auto sheetPath = workDir / "pdf_sheet.jpg";
        std::vector<std::string> fargs = {
            "-nostdin", "-hide_banner", "-loglevel", "error", "-y",
            "-threads", "2", "-filter_threads", "2"};
        const size_t n = std::min<size_t>(pages.size(), 4);
        for (size_t i = 0; i < n; ++i) {
          fargs.push_back("-i");
          fargs.push_back(pages[i].string());
        }
        std::ostringstream fc;
        for (size_t i = 0; i < n; ++i) {
          fc << "[" << i
             << ":v]scale=640:840:force_original_aspect_ratio=decrease,"
                "pad=640:840:(ow-iw)/2:(oh-ih)/2:white[p"
             << i << "];";
        }
        for (size_t i = 0; i < n; ++i) fc << "[p" << i << "]";
        fc << "xstack=inputs=" << n << ":layout=";
        if (n == 2) fc << "0_0|w0_0";
        else if (n == 3) fc << "0_0|w0_0|0_h0";
        else fc << "0_0|w0_0|0_h0|w0_h0";
        fc << ":fill=white[out]";

        fargs.push_back("-filter_complex");
        fargs.push_back(fc.str());
        fargs.push_back("-map");
        fargs.push_back("[out]");
        fargs.push_back("-frames:v");
        fargs.push_back("1");
        fargs.push_back("-q:v");
        fargs.push_back("4");
        fargs.push_back(sheetPath.string());
        auto fr = runSandboxedTool(tools.ffmpeg, fargs, 12000, 4096,
                                   2048ULL * 1024 * 1024);
        if (fr.launched && !fr.timedOut && fr.exitCode == 0 &&
            readBytesFile(sheetPath, out.pagesJpeg, 4u * 1024 * 1024)) {
          out.ok = true;
        } else if (readBytesFile(pages[0], out.pagesJpeg, 4u * 1024 * 1024)) {
          out.ok = true;
        }
      } else if (!pages.empty()) {
        if (readBytesFile(pages[0], out.pagesJpeg, 4u * 1024 * 1024))
          out.ok = true;
      }
    }
  }
  return out;
}

PdfExtractResult extractPdfContent(const ToolCapabilities& tools,
                                   const ces::Bytes& pdfBytes,
                                   size_t maxTextBytes, bool renderPages) {
  PdfExtractResult out;
  if (pdfBytes.empty()) {
    out.error = "empty pdf";
    return out;
  }
  TempWorkDir tmp;
  if (!tmp.ok()) {
    out.error = "temp dir failed";
    return out;
  }
  auto inPath = tmp.dir / "in.pdf";
  if (!writeBytesFile(inPath, pdfBytes)) {
    out.error = "write temp pdf failed";
    return out;
  }
  return extractPdfFromPath(tools, inPath, tmp.dir, maxTextBytes, renderPages);
}

ArchiveInspectResult inspectZipArchive(const ces::Bytes& zipBytes,
                                       size_t maxEntries,
                                       size_t maxEntryBytes,
                                       size_t maxTotalBytes) {
  ArchiveInspectResult res;
  const size_t sz = zipBytes.size();
  if (sz < 22) return res;

  size_t eocdOff = std::string::npos;
  size_t minSearch = sz > 65557 ? sz - 65557 : 0;
  for (size_t i = sz - 22;; --i) {
    if (readLe32(zipBytes.data() + i) == 0x06054b50u) {
      const uint16_t cmtLen = readLe16(zipBytes.data() + i + 20);
      if (i + 22 + cmtLen == sz) {
        eocdOff = i;
        break;
      }
    }
    if (i == minSearch) break;
  }
  if (eocdOff == std::string::npos) return res;

  uint16_t cdEntries = readLe16(zipBytes.data() + eocdOff + 10);
  uint32_t cdSize = readLe32(zipBytes.data() + eocdOff + 12);
  uint32_t cdOff = readLe32(zipBytes.data() + eocdOff + 16);
  const uint64_t cdEnd = static_cast<uint64_t>(cdOff) + cdSize;
  if (cdEnd > sz) return res;

  res.ok = true;
  // A blank picture shrinks 1000 times and harms nobody. So the ratio counts
  // for the archive as a whole, and for one entry only when it is huge (below).
  constexpr uint32_t kHugeEntryBytes = 256u * 1024 * 1024;
  uint64_t sumComp = 0, sumUncomp = 0;
  uint64_t at = cdOff;
  for (uint16_t idx = 0; idx < cdEntries && at + 46 <= cdEnd; ++idx) {
    const uint8_t* h = zipBytes.data() + at;
    if (readLe32(h) != 0x02014b50u) break;
    sumComp += readLe32(h + 20);
    sumUncomp += readLe32(h + 24);
    at += 46ULL + readLe16(h + 28) + readLe16(h + 30) + readLe16(h + 32);
  }
  if (sumUncomp > maxEntryBytes &&
      sumUncomp / std::max<uint64_t>(sumComp, 1) > 100) {
    res.suspiciousBomb = true;
    res.bombReason = "Suspicious zip-bomb compression ratio of the archive";
    return res;
  }

  uint64_t pos = cdOff;
  size_t totalOut = 0;

  for (uint16_t idx = 0; idx < cdEntries; ++idx) {
    if (pos + 46 > cdEnd) break;
    if (readLe32(zipBytes.data() + pos) != 0x02014b50u) break;

    uint16_t flags = readLe16(zipBytes.data() + pos + 8);
    uint16_t method = readLe16(zipBytes.data() + pos + 10);
    uint32_t compSize = readLe32(zipBytes.data() + pos + 20);
    uint32_t uncompSize = readLe32(zipBytes.data() + pos + 24);
    uint16_t nameLen = readLe16(zipBytes.data() + pos + 28);
    uint16_t extraLen = readLe16(zipBytes.data() + pos + 30);
    uint16_t commentLen = readLe16(zipBytes.data() + pos + 32);
    uint32_t localOff = readLe32(zipBytes.data() + pos + 42);

    const uint64_t recLen =
        46ULL + nameLen + extraLen + commentLen;
    if (pos + recLen > cdEnd) break;
    std::string entryName(
        reinterpret_cast<const char*>(zipBytes.data() + pos + 46), nameLen);
    pos += recLen;

    if (entryName.empty() || entryName.back() == '/') continue;

    if (uncompSize > kHugeEntryBytes &&
        uncompSize / std::max<uint32_t>(compSize, 1) > 100) {
      res.suspiciousBomb = true;
      res.bombReason = "Suspicious zip-bomb compression ratio in entry " + entryName;
      return res;
    }

    if (res.entries.size() >= maxEntries) {
      res.truncated = true;
      break;
    }

    ArchiveEntry ae;
    ae.name = entryName;
    ae.uncompressedSize = uncompSize;
    ae.encrypted = (flags & 0x0001u) != 0;
    if (ae.encrypted) {
      res.hasEncrypted = true;
      res.entries.push_back(std::move(ae));
      continue;
    }

    if (totalOut >= maxTotalBytes) {
      res.truncated = true;
      break;
    }
    const size_t remainingTotal = maxTotalBytes - totalOut;
    if (uncompSize > maxEntryBytes || uncompSize > remainingTotal) {
      res.truncated = true;
      continue;
    }

    if (static_cast<uint64_t>(localOff) + 30 > sz) continue;
    if (readLe32(zipBytes.data() + localOff) != 0x04034b50u) continue;
    uint16_t lNameLen = readLe16(zipBytes.data() + localOff + 26);
    uint16_t lExtraLen = readLe16(zipBytes.data() + localOff + 28);
    uint64_t dataOff = static_cast<uint64_t>(localOff) + 30 + lNameLen + lExtraLen;
    if (dataOff + compSize > sz) continue;

    if (method == 0) {
      if (compSize > maxEntryBytes || compSize > remainingTotal) {
        res.truncated = true;
        continue;
      }
      ae.data.assign(zipBytes.data() + dataOff,
                     zipBytes.data() + dataOff + compSize);
      totalOut += ae.data.size();
      res.entries.push_back(std::move(ae));
    } else if (method == 8) {
      bool bomb = false;
      bool trunc = false;
      size_t cap = std::min(maxEntryBytes, remainingTotal);
      if (decompressBounded<CryptoPP::Inflator>(
              zipBytes.data() + dataOff, compSize, cap, ae.data, bomb, trunc)) {
        totalOut += ae.data.size();
        res.entries.push_back(std::move(ae));
      } else if (bomb) {
        res.suspiciousBomb = true;
        res.bombReason = "Zip-bomb stream overflow while inflating " + entryName;
        return res;
      } else if (trunc) {
        res.truncated = true;
      }
    }
  }
  return res;
}

bool decompressGzipBounded(const ces::Bytes& gzBytes, ces::Bytes& outData,
                           bool& outSuspiciousBomb, size_t maxOutBytes,
                           bool* outTruncated) {
  outData.clear();
  outSuspiciousBomb = false;
  if (outTruncated) *outTruncated = false;
  if (gzBytes.size() < 10) return false;
  bool trunc = false;
  bool ok = decompressBounded<CryptoPP::Gunzip>(
      gzBytes.data(), gzBytes.size(), maxOutBytes, outData, outSuspiciousBomb,
      trunc);
  if (outTruncated) *outTruncated = trunc;
  return ok;
}

AvScanResult scanFilePathWithClamAv(const ToolCapabilities& tools,
                                    const std::filesystem::path& filePath) {
  AvScanResult res;
  const bool daemonLive = (!tools.clamdscan.empty() && clamdSocketExists());
  if (!daemonLive && tools.clamscan.empty()) return res;

  auto runOnce = [&](bool useDaemon) -> SubprocResult {
    const std::string& bin = useDaemon ? tools.clamdscan : tools.clamscan;
    std::vector<std::string> args =
        useDaemon
            ? std::vector<std::string>{"--no-summary", "--fdpass", filePath.string()}
            : std::vector<std::string>{"--no-summary", filePath.string()};
    const uint64_t memCap =
        useDaemon ? (512ULL * 1024 * 1024) : (3072ULL * 1024 * 1024);
    const int timeoutMs = useDaemon ? 10000 : 30000;
    return runSandboxedTool(bin, args, timeoutMs, 4096, memCap);
  };

  SubprocResult r = runOnce(daemonLive);
  if (daemonLive && (!r.launched || r.timedOut || r.exitCode == 2) &&
      !tools.clamscan.empty()) {
    r = runOnce(false);
  }
  if (!r.launched || r.timedOut) {
    res.error = r.timedOut ? "clamav timed out" : "clamav launch failed";
    return res;
  }
  res.ran = true;
  if (r.exitCode == 1) {
    res.infected = true;
    std::string s(r.out.begin(), r.out.end());
    auto colon = s.find(':');
    if (colon != std::string::npos) {
      std::string tail = s.substr(colon + 1);
      auto foundPos = tail.rfind("FOUND");
      if (foundPos != std::string::npos) tail = tail.substr(0, foundPos);
      res.signature = detail::sanitizeSingleLine(detail::trim(tail), 120);
    }
    if (res.signature.empty()) res.signature = "Malware.ClamAV";
  } else if (r.exitCode != 0) {
    res.ran = false;
    res.error = "clamav exit " + std::to_string(r.exitCode);
  }
  return res;
}

AvScanResult scanWithClamAv(const ToolCapabilities& tools,
                            const ces::Bytes& rawBytes,
                            const std::string& hintExt) {
  AvScanResult res;
  if (rawBytes.empty()) return res;
  if (!tools.hasClamAv() && tools.clamscan.empty()) return res;
  TempWorkDir tmp;
  if (!tmp.ok()) {
    res.error = "temp dir failed";
    return res;
  }
  auto inPath = tmp.dir / ("sample" + hintExt);
  if (!writeBytesFile(inPath, rawBytes)) {
    res.error = "write temp file failed";
    return res;
  }
  return scanFilePathWithClamAv(tools, inPath);
}

}  // namespace ces::agent
