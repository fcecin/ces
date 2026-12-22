#pragma once

#include <ces/buffer.h>

#include <boost/json.hpp>

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace ces::agent {

// Auto-discovered external open-source extractors/scanners (absolute paths in
// trusted system directories only; invoked strictly via execv with RLIMITs,
// never via a shell).
struct ToolCapabilities {
  std::string ffmpeg;
  std::string ffprobe;
  std::string pdftotext;
  std::string pdftoppm;
  std::string clamdscan;
  std::string clamscan;
  bool clamdSocketReady = false;

  bool hasFfmpeg() const { return !ffmpeg.empty(); }
  bool hasPdfText() const { return !pdftotext.empty(); }
  bool hasPdfRender() const { return !pdftoppm.empty(); }
  bool hasClamAv() const {
    return (!clamdscan.empty() && clamdSocketReady) || !clamscan.empty();
  }

  boost::json::object toJson(bool visionEnabled = true) const;
  std::string summary(bool visionEnabled = true) const;
};

ToolCapabilities probeTools();

// RAII mode-0700 temp directory for sandboxed media/AV subprocesses.
struct TempWorkDir {
  std::filesystem::path dir;
  TempWorkDir();
  ~TempWorkDir();
  TempWorkDir(const TempWorkDir&) = delete;
  TempWorkDir& operator=(const TempWorkDir&) = delete;
  bool ok() const { return !dir.empty(); }
};

bool writeBytesFile(const std::filesystem::path& p, const ces::Bytes& data);

// Pure C++ 256-bit perceptual difference hash (64 lowercase hex chars).
// Computes horizontal gradient comparisons across a 17x16 grayscale grid.
std::string computeDHash256FromGray17x16(const uint8_t* gray272);
int hammingDistanceHex256(const std::string& hexA, const std::string& hexB);

// Single-pass sandboxed image preparation (via ffmpeg when present):
// Computes the 256-bit perceptual dHash AND optionally resizes the image to
// <= maxDim px JPEG in ONE single ffmpeg invocation (avoiding double /tmp
// writes and double process spawns).
struct PreparedImage {
  std::string phashHex;   // empty if ffmpeg unavailable or failed
  ces::Bytes jpegBytes;   // populated when needResize=true and ffmpeg succeeded
};

PreparedImage prepareImageWithFfmpeg(const ToolCapabilities& tools,
                                     const ces::Bytes& rawBytes,
                                     const std::string& fileKind,
                                     bool needResize, uint32_t maxDim = 1280);

// The number of pictures in a GIF, counted up to 2. Two mean an animation.
int gifPictures(const ces::Bytes& gif);

// Economic video keyframe contact-sheet extractor (via ffmpeg/ffprobe):
// Extracts up to 6 evenly spaced keyframes across the video and stitches them
// into ONE 3x2 JPEG contact sheet so an entire video takes ONE vision call.
struct VideoExtractResult {
  bool ok = false;
  ces::Bytes contactSheetJpeg;
  double durationSec = 0.0;
  uint32_t frameCount = 0;
  std::string error;
};

VideoExtractResult extractVideoContactSheet(const ToolCapabilities& tools,
                                            const ces::Bytes& videoBytes,
                                            const std::string& fileKind);

// Economic PDF extractor (via pdftotext + pdftoppm + optional ffmpeg tiling):
// Extracts bounded UTF-8 text plus a single 2x2 contact sheet of up to 4
// rendered pages. Accepts an already-materialized temp file path so ClamAV
// and Poppler share a single /tmp copy.
struct PdfExtractResult {
  bool ok = false;
  std::string text;
  ces::Bytes pagesJpeg;
  uint32_t renderedPages = 0;
  std::string error;
};

PdfExtractResult extractPdfFromPath(const ToolCapabilities& tools,
                                    const std::filesystem::path& inPath,
                                    const std::filesystem::path& workDir,
                                    size_t maxTextBytes,
                                    bool renderPages = true);

PdfExtractResult extractPdfContent(const ToolCapabilities& tools,
                                   const ces::Bytes& pdfBytes,
                                   size_t maxTextBytes,
                                   bool renderPages = true);

// Pure C++ bounded ZIP archive inspector (uses statically linked Crypto++
// Inflator with strict zip-bomb and size-cap limits).
struct ArchiveEntry {
  std::string name;
  ces::Bytes data;
  uint64_t uncompressedSize = 0;
  bool encrypted = false;
};

struct ArchiveInspectResult {
  bool ok = false;
  bool suspiciousBomb = false;
  bool truncated = false;
  bool hasEncrypted = false;
  std::string bombReason;
  std::vector<ArchiveEntry> entries;
};

ArchiveInspectResult inspectZipArchive(const ces::Bytes& zipBytes,
                                       size_t maxEntries = 32,
                                       size_t maxEntryBytes = 4u * 1024 * 1024,
                                       size_t maxTotalBytes = 16u * 1024 * 1024);

// Pure C++ bounded gzip decompressor (Crypto++ Gunzip) with bomb protection.
// Distinguishes genuine decompression bombs (ratio > 100x) from legitimate
// streams that merely exceed maxOutBytes (reported via outTruncated).
bool decompressGzipBounded(const ces::Bytes& gzBytes, ces::Bytes& outData,
                           bool& outSuspiciousBomb,
                           size_t maxOutBytes = 4u * 1024 * 1024,
                           bool* outTruncated = nullptr);

// Sandboxed ClamAV scanner (prefers resident clamdscan <50 ms, automatically
// falls back to clamscan if clamd socket drops).
struct AvScanResult {
  bool ran = false;
  bool infected = false;
  std::string signature;
  std::string error;
};

AvScanResult scanFilePathWithClamAv(const ToolCapabilities& tools,
                                    const std::filesystem::path& filePath);

AvScanResult scanWithClamAv(const ToolCapabilities& tools,
                            const ces::Bytes& rawBytes,
                            const std::string& hintExt = ".bin");

}  // namespace ces::agent
