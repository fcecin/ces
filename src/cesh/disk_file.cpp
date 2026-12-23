#include "disk_file.h"

#include "platform.h"

#include <ces/types.h>
#include <ces/util/ctrlc.h>

#include <algorithm>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <limits>
#include <vector>

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

using namespace ces;

namespace {

// Sub-MB chunks: the server caps WRITE/READ at 1 MB, and RUDP's
// per-channel reorder buffer is also 1 MB, so a 1 MB chunk leaves
// no headroom for retransmits. 512 KB stays within both limits.
constexpr size_t kChunkSize = 512 * 1024;

uint64_t currentPid() {
#ifdef _WIN32
  return static_cast<uint64_t>(_getpid());
#else
  return static_cast<uint64_t>(::getpid());
#endif
}

std::atomic<uint64_t> gPartSeq{0};

// The 15-min upfront rent of `size` bytes at `feeFileRent` a byte-day, saturating.
// 15 min is 1/96 of a day. 64-bit math only, so MSVC and 32-bit targets compile it.
uint64_t upfrontRent(uint64_t size, uint64_t feeFileRent) {
  if (feeFileRent == 0 || size == 0) return 0;
  constexpr uint64_t kDiv = 96;
  constexpr uint64_t kMax = std::numeric_limits<uint64_t>::max();
  const uint64_t q = size / kDiv;
  const uint64_t r = size % kDiv;
  if (q > 0 && feeFileRent > kMax / q) return kMax;
  const uint64_t term1 = q * feeFileRent;
  const uint64_t p = feeFileRent / kDiv;
  const uint64_t s = feeFileRent % kDiv;
  // r < 96, so r*p < kMax and r*s < 9216; neither can overflow.
  const uint64_t term2 = r * p + (r * s) / kDiv;
  if (term1 > kMax - term2) return kMax;
  return term1 + term2;
}

DiskPut putDiskFileChunks(const std::function<CesClient&()>& getMain, CesFileClient& fc,
                          const minx::Hash& signer, const std::string& remote,
                          uint64_t totalSize, uint64_t deposit,
                          const std::function<bool(uint64_t offset, size_t len, ces::Bytes& out)>&
                              readChunk) {
  DiskPut out;
  auto step = [&](const char* what, uint8_t rc) {
    out.rc = rc;
    if (rc != CES_OK) out.what = what;
    return rc == CES_OK;
  };

  // The prices size the default deposit only, so an explicit one costs no query.
  uint64_t feeFileRent = 0, feeFileWrite = 0, fileBaseBytes = 0;
  if (deposit == 0) {
    std::vector<ServerInfoEntry> entries;
    if (!step("builtin-info file", getMain().queryBuiltinInfo("file", entries))) return out;
    for (const auto& e : entries) {
      uint64_t* fee = e.key == "feeFileRent" ? &feeFileRent
                    : e.key == "feeFileWrite" ? &feeFileWrite
                    : e.key == "fileBaseBytes" ? &fileBaseBytes : nullptr;
      if (fee) { try { *fee = std::stoull(e.value); } catch (...) {} }
    }
  }
  const uint64_t writeCost = (totalSize + 1023) / 1024 * feeFileWrite;   // per KB, ceil
  const uint64_t rentBytes = totalSize + fileBaseBytes;
  // The server does not meter /s/.
  const bool serverZone = remote.rfind("/s/", 0) == 0;

  // STAT first to decide CREATE vs RESIZE path.
  CesFileClient::StatInfo info;
  const uint8_t src = fc.stat(remote, info);
  // For each path in /m/ the server says NOT_OWNER, to its owner too, with a file
  // there or not. So a put there tries the CREATE.
  const bool hidden = src == CES_ERROR_NOT_OWNER && remote.rfind("/m/", 0) == 0;
  // The steps so far only ask. After this answer, the next ones change the file.
  out.onlyAsked = src != CES_OK && src != CES_ERROR_FILE_NOT_FOUND && !hidden;
  if (src == CES_OK) {
    if (!serverZone) {
      // Anyone can pay a deposit, and only the owner can write. So without this
      // check the deposit goes to another person, and the put fails after it.
      if (info.ownerPubkey != signer) {
        step("put", CES_ERROR_NOT_OWNER);
        return out;
      }
      // Top up for the write cost, the upfront rent on any growth (burned), and a
      // 15-min rent float for the whole file, which also pays the rent during the
      // upload. An explicit deposit comes on top.
      const uint64_t grow = totalSize > info.size ? totalSize - info.size : 0;
      const uint64_t need = writeCost + upfrontRent(grow, feeFileRent) +
                            upfrontRent(rentBytes, feeFileRent);
      const uint64_t topUp = (need > info.fileBalance ? need - info.fileBalance : 0) + deposit;
      uint64_t newBal = 0;
      if (topUp > 0) {
        if (!step("deposit", fc.deposit(remote, topUp, newBal))) return out;
        out.changed = true;
      }
    }
    if (info.size != totalSize) {
      uint64_t newSize = 0;
      if (!step("resize", fc.resize(remote, totalSize, newSize))) return out;
      out.changed = true;
    }
  } else if (src == CES_ERROR_FILE_NOT_FOUND || hidden) {
    // The default deposit: the burned upfront rent, the write cost, and a 15-min
    // rent float that stays after the WRITE.
    const uint64_t first = serverZone ? 0
      : deposit > 0 ? deposit : upfrontRent(rentBytes, feeFileRent) * 2 + writeCost;
    uint64_t bal = 0, cost = 0;
    const uint8_t rc = fc.create(remote, totalSize, /*pricePerKb=*/0, first, bal, cost);
    if (hidden && rc == CES_ERROR_FILE_EXISTS) {
      // An old file, whose size and balance nobody can ask for. The default deposit
      // fills its balance up to `first`. An explicit one comes on top.
      const std::optional<uint64_t> upTo =
        deposit > 0 ? std::nullopt : std::optional<uint64_t>(first);
      if (first > 0) {
        if (!step("deposit", fc.deposit(remote, first, bal, upTo))) return out;
        out.changed = true;
      }
      uint64_t newSize = 0;
      if (!step("resize", fc.resize(remote, totalSize, newSize))) return out;
    } else if (!step("create", rc)) {
      return out;
    }
    out.changed = true;
  } else {
    step("STAT", src);
    return out;
  }

  ces::Bytes chunk;
  for (uint64_t at = 0; at < totalSize;) {
    const size_t n = static_cast<size_t>(std::min<uint64_t>(kChunkSize, totalSize - at));
    if (!readChunk(at, n, chunk)) {
      out.rc = CES_OK;
      out.what = "local read at offset " + std::to_string(at);
      return out;
    }
    uint64_t newBal = 0;
    const uint8_t rc = fc.write(remote, at, chunk, newBal);
    if (rc != CES_OK) {
      out.rc = rc;
      out.what = "write at offset " + std::to_string(at);
      return out;
    }
    out.changed = true;
    at += n;
  }
  return out;
}

}  // namespace

DiskPut putDiskFile(CesClient& cc, CesFileClient& fc, const minx::Hash& signer,
                    const std::string& remote, const ces::Bytes& bytes, uint64_t deposit) {
  return putDiskFile([&cc]() -> CesClient& { return cc; }, fc, signer, remote, bytes, deposit);
}

DiskPut putDiskFile(const std::function<CesClient&()>& getMain, CesFileClient& fc,
                    const minx::Hash& signer, const std::string& remote,
                    const ces::Bytes& bytes, uint64_t deposit) {
  return putDiskFileChunks(getMain, fc, signer, remote, bytes.size(), deposit,
                           [&bytes](uint64_t at, size_t n, ces::Bytes& chunk) {
                             chunk.assign(bytes.begin() + static_cast<ptrdiff_t>(at),
                                          bytes.begin() + static_cast<ptrdiff_t>(at + n));
                             return true;
                           });
}

DiskPut putDiskFileFrom(const std::function<CesClient&()>& getMain, CesFileClient& fc,
                        const minx::Hash& signer, const std::string& remote,
                        const std::string& localPath, uint64_t deposit,
                        std::string& localErr) {
  localErr.clear();
  namespace fs = std::filesystem;
  std::error_code ec;
  const fs::file_status st = fs::status(localPath, ec);
  if (ec || !fs::is_regular_file(st)) {
    localErr = "cannot read " + localPath + ": not a regular file";
    return {};
  }
  const uint64_t totalSize = fs::file_size(localPath, ec);
  if (ec) {
    localErr = "cannot stat " + localPath + ": " + ec.message();
    return {};
  }
  std::ifstream in(localPath, std::ios::binary);
  if (!in) {
    localErr = "cannot read " + localPath;
    return {};
  }
  return putDiskFileChunks(
      getMain, fc, signer, remote, totalSize, deposit,
      [&in, &localPath, &localErr](uint64_t at, size_t n, ces::Bytes& chunk) {
        in.seekg(static_cast<std::streamoff>(at), std::ios::beg);
        chunk.resize(n);
        in.read(reinterpret_cast<char*>(chunk.data()), static_cast<std::streamsize>(n));
        if (in.bad() || static_cast<size_t>(in.gcount()) != n) {
          localErr = "truncated read from " + localPath + " at offset " + std::to_string(at);
          return false;
        }
        return true;
      });
}

DiskGet getDiskFile(CesFileClient& fc, const std::string& remote, uint64_t size,
                    const std::function<bool(const ces::Bytes& chunk)>& sink,
                    std::optional<uint64_t> maxPricePerKb) {
  bool anyRead = false;
  for (uint64_t at = 0; at < size;) {
    if (ces::interrupted())   // each read is paid
      return {CES_OK, "stopped at offset " + std::to_string(at), anyRead};
    const auto n = static_cast<uint32_t>(std::min<uint64_t>(kChunkSize, size - at));
    ces::Bytes chunk;
    minx::Hash rangeHash;
    const uint8_t rc = fc.read(remote, at, n, chunk, rangeHash, maxPricePerKb);
    if (rc != CES_OK) return {rc, "read at offset " + std::to_string(at) + " failed", anyRead};
    anyRead = true;
    if (!sink(chunk)) return {CES_OK, "write failed at offset " + std::to_string(at), anyRead};
    if (chunk.empty()) return {CES_ERROR_INTERNAL, "read at offset " + std::to_string(at) + " failed", anyRead};
    at += chunk.size();
  }
  return {CES_OK, {}, anyRead};
}

DiskGet getDiskFileTo(CesFileClient& fc, const std::string& remote, uint64_t size,
                      const std::string& path,
                      std::optional<uint64_t> maxPricePerKb) {
  namespace fs = std::filesystem;
  std::error_code ec;
  auto fill = [&](std::ofstream& out) {
    DiskGet got = getDiskFile(fc, remote, size, [&out](const ces::Bytes& chunk) {
      out.write(reinterpret_cast<const char*>(chunk.data()),
                static_cast<std::streamsize>(chunk.size()));
      return static_cast<bool>(out);
    }, maxPricePerKb);
    out.close();
    if (got.ok() && !out) got = {CES_OK, "failed to flush " + path, got.anyRead};
    return got;
  };

  const fs::file_status st = fs::status(path, ec);   // follows a link
  // Each read is paid, so find this before the first one.
  if (fs::is_directory(st))
    return {CES_OK, "the local destination is a directory: " + path, false};
  if (fs::exists(st) && !fs::is_regular_file(st)) {
    // A device or a pipe takes the bytes. A rename would put a file in its place.
    std::ofstream out(path, std::ios::binary);
    if (!out) return {CES_OK, "cannot open local destination: " + path, false};
    return fill(out);
  }
  // Through a link, replace the file that it names, and not the link.
  fs::path dst(path);
  if (fs::is_symlink(fs::symlink_status(dst, ec))) {
    const fs::path real = fs::canonical(dst, ec);
    if (!ec) dst = real;
  }
  const uint64_t seq = gPartSeq.fetch_add(1, std::memory_order_relaxed);
  const fs::path part(
      dst.string() + ".part." + std::to_string(currentPid()) + "." + std::to_string(seq));
  std::ofstream out(part, std::ios::binary | std::ios::trunc);
  if (!out) return {CES_OK, "cannot open local destination: " + path, false};
  // The mode of the old file, before the first byte is in the new one.
  if (fs::is_regular_file(st)) fs::permissions(part, st.permissions(), ec);
  DiskGet got = fill(out);
  if (got.ok() && !platform::replaceFileAtomic(part, dst, ec))
    got = {CES_OK, "rename to " + path + " failed: " + ec.message(), got.anyRead};
  if (!got.ok()) fs::remove(part, ec);
  return got;
}
