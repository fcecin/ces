// audit_dsl.h - hermetic opaque-handle LuaJIT DSL for builtin:audit.
//
// Scripts never hold raw file bytes in Lua RAM. audit.read() returns an
// opaque C++ BufHandle userdata tagged with source-file provenance; Lua only
// chains C++-owned data transforms and calls audit.submit(handle [, opts]).
//
// Security invariants enforced inside the runner:
// - Stripped LuaJIT state (JIT off, wrapped allocator with 2 MiB hard cap,
//   wrapped pcall/xpcall that cannot swallow budget/timeout aborts, no
//   io/os/package/debug/ffi/coroutine/bit/load*/string.{find,match,gsub,
//   gmatch,format,dump,rep}/table.{concat,sort,insert,remove,move,maxn,
//   foreach,foreachi}).
// - Hard caps on instructions, wall time, external stop flag, ops, slices,
//   handles, submits, caller parameter bytes, per-handle bytes, and total
//   handle-pool bytes.
// - Multi-owner framing guard: distinct-owner inputs must be full-file reads
//   (>= 16B each), combined only before an untainted empty-AAD
//   chacha20_poly1305 transform, with all other transforms forbidden afterward.
// - Anti-OTP guard: xor_key requires key <= 64B, cumulative xor key bytes * 8
//   <= both buffer size and unique source span bytes, and forbids downstream
//   slice/deinterleave; zero-byte reads/slices and lossy bit-shifts are absent.

#pragma once

#include <ces/buffer.h>
#include <ces/types.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

namespace ces {

struct AuditLimits {
  uint32_t maxOps = 128;
  uint32_t maxSlices = 32;
  uint32_t maxHandles = 64;
  uint32_t maxSubmits = 1;
  uint32_t maxParamBytes = 256;
  uint32_t maxHandleBytes = 4u * 1024 * 1024;
  uint32_t maxTotalBytes = 16u * 1024 * 1024;
  uint32_t maxLuaInstructions = 200'000;
  uint32_t timeoutMs = 2000;
};

struct AuditCapabilities {
  bool stage0 = false;  // there are rules to compare an artifact with
  bool llm = false;
  bool vision = false;
};

struct AuditRates {
  uint64_t flatFee = 0;
  uint64_t byteFee = 0;
  uint64_t llmSurcharge = 0;
  uint64_t feeQuery = 0;
  uint64_t priceUnit = PRICE_UNIT;
};

struct AuditSourceRef {
  std::string path;
  std::string ownerHex;
  std::string sha256Hex;
  uint64_t offset = 0;
  uint64_t length = 0;
  uint64_t totalSize = 0;
};

// A run of bytes of an artifact, and the place that it comes from: the file as
// it is stored, or the output of the last decoder. rot and xor_key keep the
// place, so the bytes there can differ.
struct AuditPiece {
  const ces::Bytes* decoded = nullptr;  // null = the file
  uint64_t offset = 0;
  uint64_t length = 0;
  bool reversed = false;
};

struct AuditSubmission {
  std::string mode;  // "auto" | "stage0" | "llm"
  ces::Bytes artifact;
  std::string artifactSha256Hex;
  std::string dagSummary;
  std::vector<AuditSourceRef> sources;
  uint32_t opCount = 0;
  uint32_t sliceCount = 0;
  uint32_t paramBytesUsed = 0;
  bool isTransformed = false;
  bool hasMultiOwner = false;
  bool usedAuthenticatedTransform = false;
  // True only for PRF-keyed empty-AAD AEAD (chacha20_poly1305, 128-bit
  // chosen-key/nonce forgery resistance; distinguishes from 2^32 chosen-key
  // AES-GCM J0 forgery).
  bool usedStrongAead = false;
  bool hasXorOrSubsetting = false;
  // True when an opaque subsetting op (slice on non-exact segments,
  // deinterleave, or zip_entry) ran on a multi-source handle without pruning
  // sources. The model reads it, to name the culprit_files.
  bool hasOpaqueMultiSourceSubset = false;
  // The pieces of the artifact, in its order. Empty when there are too many, or when a
  // decoder read several.
  std::vector<AuditPiece> pieces;
};

struct AuditVerdict {
  uint8_t cesStatus = CES_OK;
  std::string verdict;  // "clean" | "flagged" | "rejected" | "error"
  std::string action;   // "none" | "report" | "quarantine" | "delete"
  std::string stage;    // "stage0" | "llm" | "cache" | "guard"
  bool cached = false;
  uint64_t charged = 0;
  uint32_t filesActed = 0;
  std::string detail;
};

class AuditDslHost {
 public:
  virtual ~AuditDslHost() = default;

  virtual AuditCapabilities capabilities() const = 0;
  virtual AuditRates rates() const = 0;
  virtual AuditLimits limits() const = 0;
  virtual int64_t callerBalance() = 0;

  virtual bool statPublicFile(const std::string& path, uint64_t& outSize,
                              std::string& outSha256Hex,
                              std::string& outOwnerHex) = 0;
  virtual bool readPublicFile(const std::string& path, uint64_t offset,
                              uint64_t maxBytes, ces::Bytes& outData,
                              uint64_t& outTotalSize,
                              std::string& outSha256Hex,
                              std::string& outOwnerHex) = 0;
  virtual AuditVerdict evaluateSubmission(const AuditSubmission& sub) = 0;
  // The clock of the time limit of a script.
  virtual std::chrono::steady_clock::time_point now() const {
    return std::chrono::steady_clock::now();
  }
};

struct AuditDslRunResult {
  bool ok = false;
  std::string error;
  bool submitted = false;
  AuditVerdict lastVerdict;
  uint64_t totalCharged = 0;
  uint32_t totalFilesActed = 0;
};

// Canonical list of supported transform names (exposed by audit.caps()).
const std::vector<std::string>& auditDslTransformNames();

// Execute one text-only Lua audit DSL script in a hermetic LuaJIT state.
AuditDslRunResult runAuditDsl(const std::string& script, AuditDslHost& host,
                              const std::atomic<bool>* stopFlag = nullptr);

}  // namespace ces
