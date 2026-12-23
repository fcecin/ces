// Upload and download of a file of the L2 store (/ces/file/1), for
// `cesh file put|get` and `cesh rpc`.

#pragma once

#include <ces/client.h>
#include <ces/l2/file_client.h>

#include <cstdint>
#include <functional>
#include <optional>
#include <string>

struct DiskPut {
  uint8_t rc = 0;        // CES_OK, or why the step `what` failed
  std::string what;
  bool changed = false;  // a step before the failure changed the file or its balance
  bool onlyAsked = true; // it ended at a question: no step that changes something went out
};

// Create `remote` with `bytes`, or give it these bytes. `deposit` is raw credits
// for the file's balance. With 0, the deposit is the write cost and the rent of
// a short time, and the prices come from a paid builtin-info on `cc`.
// `signer` is the key of `fc`. A file that another key owns fails with NOT_OWNER
// before the deposit.
DiskPut putDiskFile(ces::CesClient& cc, ces::CesFileClient& fc, const minx::Hash& signer,
                    const std::string& remote, const ces::Bytes& bytes, uint64_t deposit);

// Same as above, resolving the main-port client lazily only when `deposit == 0`.
DiskPut putDiskFile(const std::function<ces::CesClient&()>& getMain, ces::CesFileClient& fc,
                    const minx::Hash& signer, const std::string& remote,
                    const ces::Bytes& bytes, uint64_t deposit);

// Stream a local regular file directly to `remote` in fixed-size chunks without
// loading the whole file into memory. Sets `localErr` on local file/read errors.
DiskPut putDiskFileFrom(const std::function<ces::CesClient&()>& getMain, ces::CesFileClient& fc,
                        const minx::Hash& signer, const std::string& remote,
                        const std::string& localPath, uint64_t deposit, std::string& localErr);

struct DiskGet {
  uint8_t rc = 0;        // the code of a failed read
  std::string what;      // empty = done
  bool anyRead = false;  // at least one chunk read succeeded on the server
  bool ok() const { return what.empty(); }
};

// Read `size` bytes of `remote` and give each chunk to `sink`, so the peak
// memory is one chunk. A sink that returns false ends the download.
DiskGet getDiskFile(ces::CesFileClient& fc, const std::string& remote, uint64_t size,
                    const std::function<bool(const ces::Bytes& chunk)>& sink,
                    std::optional<uint64_t> maxPricePerKb = std::nullopt);

// The same into the local file `path`. It writes `path`.part and renames it over
// `path` at the end, so a failure leaves the old file as it was.
DiskGet getDiskFileTo(ces::CesFileClient& fc, const std::string& remote, uint64_t size,
                      const std::string& path,
                      std::optional<uint64_t> maxPricePerKb = std::nullopt);
