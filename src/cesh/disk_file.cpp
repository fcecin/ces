#include "disk_file.h"

#include "platform.h"

#include <ces/types.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <limits>
#include <vector>

using namespace ces;

namespace {

// Sub-MB chunks: the server caps WRITE/READ at 1 MB, and RUDP's
// per-channel reorder buffer is also 1 MB, so a 1 MB chunk leaves
// no headroom for retransmits. 512 KB stays within both limits.
constexpr size_t kChunkSize = 512 * 1024;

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

}  // namespace

DiskPut putDiskFile(CesClient& cc, CesFileClient& fc, const std::string& remote,
                    const ces::Bytes& bytes, uint64_t deposit) {
  DiskPut out;
  auto step = [&](const char* what, uint8_t rc) {
    out.rc = rc;
    if (rc != CES_OK) out.what = what;
    return rc == CES_OK;
  };

  // The prices size the default deposit only, so an explicit one costs no query.
  uint64_t feeFileRent = 0, feeFileWrite = 0;
  if (deposit == 0) {
    std::vector<ServerInfoEntry> entries;
    if (!step("builtin-info file", cc.queryBuiltinInfo("file", entries))) return out;
    for (const auto& e : entries) {
      uint64_t* fee = e.key == "feeFileRent" ? &feeFileRent
                    : e.key == "feeFileWrite" ? &feeFileWrite : nullptr;
      if (fee) { try { *fee = std::stoull(e.value); } catch (...) {} }
    }
  }
  const uint64_t writeCost = (bytes.size() + 1023) / 1024 * feeFileWrite;   // per KB, ceil
  // The server does not meter /s/.
  const bool serverZone = remote.rfind("/s/", 0) == 0;

  // STAT first to decide CREATE vs RESIZE path.
  CesFileClient::StatInfo info;
  const uint8_t src = fc.stat(remote, info);
  if (src == CES_OK) {
    if (!serverZone) {
      // Top up for the write cost of the new content and the upfront rent on any
      // growth. The upfront is burned, so it counts two times: the burn, and a
      // 15-min float that the new bytes live on. An explicit deposit comes on top.
      const uint64_t grow = bytes.size() > info.size ? bytes.size() - info.size : 0;
      const uint64_t need = writeCost + upfrontRent(grow, feeFileRent) * 2;
      const uint64_t topUp = (need > info.fileBalance ? need - info.fileBalance : 0) + deposit;
      uint64_t newBal = 0;
      if (topUp > 0) {
        if (!step("deposit", fc.deposit(remote, topUp, newBal))) return out;
        out.changed = true;
      }
    }
    if (info.size != bytes.size()) {
      uint64_t newSize = 0;
      if (!step("resize", fc.resize(remote, bytes.size(), newSize))) return out;
      out.changed = true;
    }
  } else if (src == CES_ERROR_FILE_NOT_FOUND) {
    // The default deposit: the burned upfront rent, the write cost, and a 15-min
    // rent float that stays after the WRITE.
    const uint64_t first = serverZone ? 0
      : deposit > 0 ? deposit : upfrontRent(bytes.size(), feeFileRent) * 2 + writeCost;
    uint64_t bal = 0, cost = 0;
    if (!step("create", fc.create(remote, bytes.size(), /*pricePerKb=*/0, first, bal, cost)))
      return out;
    out.changed = true;
  } else {
    step("STAT", src);
    return out;
  }

  for (size_t at = 0; at < bytes.size();) {
    const size_t n = std::min(kChunkSize, bytes.size() - at);
    uint64_t newBal = 0;
    const uint8_t rc = fc.write(remote, at, ces::Bytes(bytes.begin() + at, bytes.begin() + at + n),
                                newBal);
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

DiskGet getDiskFile(CesFileClient& fc, const std::string& remote, uint64_t size,
                    const std::function<bool(const ces::Bytes& chunk)>& sink) {
  for (uint64_t at = 0; at < size;) {
    const auto n = static_cast<uint32_t>(std::min<uint64_t>(kChunkSize, size - at));
    ces::Bytes chunk;
    minx::Hash rangeHash;
    const uint8_t rc = fc.read(remote, at, n, chunk, rangeHash);
    if (rc != CES_OK) return {rc, "read at offset " + std::to_string(at) + " failed"};
    if (!sink(chunk)) return {CES_OK, "write failed at offset " + std::to_string(at)};
    if (chunk.empty()) return {CES_ERROR_INTERNAL, "read at offset " + std::to_string(at) + " failed"};
    at += chunk.size();
  }
  return {};
}

DiskGet getDiskFileTo(CesFileClient& fc, const std::string& remote, uint64_t size,
                      const std::string& path) {
  const std::filesystem::path part(path + ".part");
  std::ofstream out(part, std::ios::binary | std::ios::trunc);
  if (!out) return {CES_OK, "cannot open local destination: " + path};
  DiskGet got = getDiskFile(fc, remote, size, [&out](const ces::Bytes& chunk) {
    out.write(reinterpret_cast<const char*>(chunk.data()),
              static_cast<std::streamsize>(chunk.size()));
    return static_cast<bool>(out);
  });
  out.close();
  std::error_code ec;
  if (got.ok() && !out) got = {CES_OK, "failed to flush " + path};
  if (got.ok() && !platform::replaceFileAtomic(part, path, ec))
    got = {CES_OK, "rename to " + path + " failed: " + ec.message()};
  if (!got.ok()) std::filesystem::remove(part, ec);
  return got;
}
