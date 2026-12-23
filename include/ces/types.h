#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <cassert>
#include <chrono>
#include <compare>
#include <cstdint>
#include <cstring>
#include <functional>
#include <vector>

#include <logkv/hex.h>
#include <minx/types.h>

namespace ces {

/**
 * Server incoming message codes.
 */
enum op_code_t : uint8_t {
  CES_TRANSFER = 0x00,           // safe: fail if dest not found
  CES_BULK_TRANSFER = 0x01,      // always auto-creates dest
  CES_QUERY_ACCOUNT = 0x02,
  CES_UNSIGNED_QUERY_ACCOUNT = 0x03,
  CES_UNSIGNED_QUERY_SOLUTION = 0x04,
  CES_CREATE_ASSET = 0x05,
  CES_UPDATE_ASSET = 0x06,
  CES_UPDATE_ASSET_META = 0x07,
  CES_UPDATE_ASSET_FAST = 0x08,
  CES_FUND_ASSET = 0x09,
  CES_BUY_ASSET = 0x0a,
  CES_GIVE_ASSET = 0x0b,
  CES_QUERY_ASSET = 0x0c,
  CES_UNSIGNED_QUERY_ASSET = 0x0d,
  CES_QUERY_SERVER_INFO = 0x0f,
  CES_OPEN_TRANSFER = 0x10,      // auto-create dest if not found
  CES_CREATE_PAYMENT = 0x11,     // create payment account
  CES_CROSS_TRANSFER = 0x12,     // inter-server transfer via peer
  CES_RUN_ASSET = 0x13,           // execute asset bytecode (CesVM)
  CES_QUERY_PEER_INFO = 0x14,          // unsigned: peer-table slot lookup (discovery)
  CES_GOSSIP = 0x15,                   // signed: flood/route a message across the server mesh
  CES_SET_ALIAS = 0x16,                // signed: set this account's alias (create on first use, edit in place after)
  CES_DELETE_ALIAS = 0x17,             // signed: erase this account's alias
  CES_QUERY_ALIAS = 0x18,              // unsigned: read an alias by id
  CES_SET_ASSET_OWNER_PAYS = 0x19,     // signed: toggle an asset's owner-pays (auto-fund) bit
  CES_CREATE_ASSET_RANGE = 0x1a,       // signed: atomically create N account-owned cells at a prefix
  CES_RUN_ALIAS = 0x1b,                // signed: execute an alias's inline program (CesVM)
  CES_REGISTER_KEYNAME = 0x1c,         // signed: bind the signer's key to a name (key IS the owner)
  CES_CLEAR_KEYNAME = 0x1d,            // signed: erase the signer's key_name
  CES_QUERY_KEYNAME = 0x1e,            // unsigned: pubkey -> name
  CES_QUERY_KEYNAME_BY_NAME = 0x1f,    // unsigned: name -> pubkey
  CES_QUERY_BUILTIN_INFO = 0x20,       // signed: KV info of one mounted builtin
  CES_SIGNED_QUERY_KEYNAME_BY_NAME = 0x21,  // signed: name -> pubkey
  CES_QUERY_NONCE = 0x22               // unsigned, with a signed answer: the nonce of an account
};

/**
 * APPLICATION-lane opcodes. These ride MINX's APPLICATION path (not
 * the signed-op path). Clients with an established MINX session may
 * push these directly; servers dispatch by opcode in
 * CesServer::incomingApplication. Values are in the 0x80+ range to
 * stay out of the signed-op op_code_t / result_code_t space.
 */
enum app_code_t : uint8_t {
  // Client↔program message (see L2 compute §4.2). Client→server:
  // target program file_key prefix + opaque payload. Server→client:
  // source program file_key prefix + opaque payload. Payload cap
  // 1 KB. Discarded silently if no program instance matches the
  // prefix.
  CES_APP_COMPUTE_MSG = 0x81
};

/**
 * Server outgoing message codes.
 */
enum result_code_t : uint8_t {
  CES_TRANSFER_RESULT = 0x00,
  CES_BULK_TRANSFER_RESULT = 0x01,
  CES_QUERY_ACCOUNT_RESULT = 0x02,
  CES_UNSIGNED_QUERY_ACCOUNT_RESULT = 0x03,
  CES_UNSIGNED_QUERY_SOLUTION_RESULT = 0x04,
  CES_CREATE_ASSET_RESULT = 0x05,
  CES_UPDATE_ASSET_RESULT = 0x06,
  CES_UPDATE_ASSET_META_RESULT = 0x07,
  CES_UPDATE_ASSET_FAST_RESULT = 0x08,
  CES_FUND_ASSET_RESULT = 0x09,
  CES_BUY_ASSET_RESULT = 0x0a,
  CES_GIVE_ASSET_RESULT = 0x0b,
  CES_QUERY_ASSET_RESULT = 0x0c,
  CES_UNSIGNED_QUERY_ASSET_RESULT = 0x0d,
  CES_QUERY_SERVER_INFO_RESULT = 0x0f,
  CES_OPEN_TRANSFER_RESULT = 0x10,
  CES_CREATE_PAYMENT_RESULT = 0x11,
  CES_CROSS_TRANSFER_RESULT = 0x12,
  CES_RUN_ASSET_RESULT = 0x13,
  CES_QUERY_PEER_INFO_RESULT = 0x14,
  CES_GOSSIP_RESULT = 0x15,
  CES_SET_ALIAS_RESULT = 0x16,
  CES_DELETE_ALIAS_RESULT = 0x17,
  CES_QUERY_ALIAS_RESULT = 0x18,
  CES_SET_ASSET_OWNER_PAYS_RESULT = 0x19,
  CES_CREATE_ASSET_RANGE_RESULT = 0x1a,
  CES_RUN_ALIAS_RESULT = 0x1b,
  CES_REGISTER_KEYNAME_RESULT = 0x1c,
  CES_CLEAR_KEYNAME_RESULT = 0x1d,
  CES_QUERY_KEYNAME_RESULT = 0x1e,
  CES_QUERY_KEYNAME_BY_NAME_RESULT = 0x1f,
  CES_QUERY_BUILTIN_INFO_RESULT = 0x20,
  CES_SIGNED_QUERY_KEYNAME_BY_NAME_RESULT = 0x21,
  CES_QUERY_NONCE_RESULT = 0x22,
  // Request is MINX_PROVE_WORK (no CES opcode for the request side)
  CES_PROVE_WORK_RESULT = 0x80
};

/**
 * Operation error codes.
 */
enum error_code_t : uint8_t {
  CES_OK = 0x00,
  CES_ERROR_ORIGIN_NOT_FOUND = 0x01,
  CES_ERROR_WRONG_NONCE = 0x02,
  CES_ERROR_INSUFFICIENT_BALANCE = 0x03,
  CES_ERROR_INSUFFICIENT_BALANCE_WITH_CREATE = 0x04,
  CES_ERROR_INVALID_TARGET_ACCOUNT = 0x05,
  CES_ERROR_WRONG_TARGET_ACCOUNT = 0x06,
  CES_ERROR_WRONG_PAYMENT_AMOUNT = 0x07,
  CES_ERROR_ASSET_EXISTS = 0x08,
  CES_ERROR_ASSET_NOT_FOUND = 0x09,
  CES_ERROR_NOT_OWNER = 0x0a,
  CES_ERROR_NOT_FOR_SALE = 0x0b,
  CES_ERROR_INSUFFICIENT_PAYMENT = 0x0c,
  CES_ERROR_TIMEOUT = 0x0d,
  CES_ERROR_INTERNAL = 0x0e,
  CES_ERROR_TARGET_NOT_FOUND = 0x0f,
  CES_ERROR_UNKNOWN_PEER = 0x10,
  CES_ERROR_QUEUE_FULL = 0x11,
  CES_ERROR_VM_FAILED = 0x12,
  CES_ERROR_DISABLED = 0x13,
  CES_ERROR_ALLOWANCE_EXCEEDED = 0x14,
  // The CesPlex bind was NACKed by the target. Raised by the
  // outbound SYS_RPC path when the remote doesn't mount the rpc
  // protocol (e.g. a plain CES server talking to another plain CES
  // server — rpc is an outbound-only capability on CES). Distinct
  // from ERROR_INTERNAL because it's a clean protocol-level refusal,
  // not a wire or I/O failure.
  CES_ERROR_PROTO_REJECTED = 0x15,
  // CesPlex file handler — GET/WRITE/etc. against a name that doesn't exist.
  CES_ERROR_FILE_NOT_FOUND = 0x16,
  // CesPlex file handler — CREATE on a name that already exists.
  CES_ERROR_FILE_EXISTS = 0x17,
  // CesPlex file handler — name fails the §1 validation rules
  // (too long, too deep, bad component, non-canonical, etc.).
  CES_ERROR_BAD_NAME = 0x18,
  // CesPlex file handler — CREATE would collide with an existing
  // directory prefix, or a file exists where a directory is needed.
  CES_ERROR_PATH_CONFLICT = 0x19,
  // File storage — CREATE would push total_bytes past
  // cesFileStoreMaxBytes. Feature is on but at capacity.
  CES_ERROR_STORE_FULL = 0x1a,
  // Compute feature — feature off (compute_max_instances == 0).
  CES_ERROR_COMPUTE_DISABLED = 0x1b,
  // Compute feature — builtin:file prerequisite not registered at bind time.
  CES_ERROR_COMPUTE_NO_FILE_HANDLER = 0x1c,
  // Compute feature — source file's file_balance too low to cover the
  // 15-min upfront deposit at LAUNCH.
  CES_ERROR_COMPUTE_FUND_TOO_LOW = 0x1d,
  // Compute feature — KILL/STAT referenced an pid that isn't
  // running (already exited, never existed, wrong owner).
  CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND = 0x1e,
  // Compute feature — LAUNCH would exceed compute_max_instances.
  CES_ERROR_COMPUTE_MAX_INSTANCES = 0x1f,
  // /ces/lua/1 — ATTACH against an instance whose accept gate is
  // closed (the program hasn't called ces.conn.set_listener).
  CES_ERROR_NOT_LISTENING = 0x20,
  // Asset is marked IMMUTABLE — its content cannot be modified.
  // updateAsset / updateAssetFast / RPC writes against an immutable
  // asset return this code. Owner, price, and funding are still
  // mutable; this only seals the 210-byte content.
  CES_ERROR_IMMUTABLE = 0x21,
  // Caller-supplied input violates a syscall/handler precondition
  // that's *not* captured by a more specific code (e.g. a host
  // string longer than the wire field's max length, a CesPlex
  // preamble shorter than its declared structure, an out-of-range
  // numeric argument). Distinct from CES_ERROR_INTERNAL: the server
  // is healthy, the *caller* sent something it shouldn't have.
  CES_ERROR_BAD_INPUT = 0x22,
  // A credit (transfer/buy/cross) would push the destination past the int48
  // balance cap (~1.4M credits). The op reverts instead of saturating, so
  // moved credits are never destroyed.
  CES_ERROR_BALANCE_OVERFLOW = 0x23,
  // Alias op referenced an id / account-selector that has no live alias.
  CES_ERROR_ALIAS_NOT_FOUND = 0x24,
  CES_ERROR_HOOK_REJECTED = 0x25,   // a destination account's GATE hook
                                     // rejected the incoming transfer
  CES_ERROR_HOOK_TARGET = 0x26,      // hook sidecar points at an asset that is
                                     // not immutable and not owned by the setter
  // SYS_L2_CALL — the 8-byte discriminator names no built-in mounted on this
  // server, or the target built-in does not implement the L2-call handler.
  CES_ERROR_UNSUPPORTED = 0x27,
  CES_ERROR_KEYNAME_TAKEN = 0x28,    // the name is already bound to another key
  CES_ERROR_KEYNAME_NOT_FOUND = 0x29,  // no key_name for this key
  // A client sets these two, and a server does not send them. UNREACHABLE: no
  // server answered at the address. CONNECTION_LOST: the channel to the
  // server closed during a call.
  CES_ERROR_UNREACHABLE = 0x2a,
  CES_ERROR_CONNECTION_LOST = 0x2b,
  // Compute services — code file's current SHA-256 differs from the service's
  // pinned service_code_sha256.
  CES_ERROR_COMPUTE_CODE_MISMATCH = 0x2c,
  // Compute services — target service exists, is not running, and cannot be
  // auto-woken (wake_policy == manual, or wake failed).
  CES_ERROR_COMPUTE_SERVICE_OFFLINE = 0x2d,
  // File READ - file's price_per_kb exceeds the caller's max_price_per_kb cap.
  CES_ERROR_PRICE_TOO_HIGH = 0x2e,
  // File ops - target path in a reserved zone (/p/cas/, /p/key/) is operator-quarantined.
  CES_ERROR_QUARANTINED = 0x2f,
  // File HEAD_PUT - incoming signed head is strictly older than stored head.
  CES_ERROR_STALE_HEAD = 0x30,
  // File ops - path is temporarily locked by a concurrent exclusive operation.
  CES_ERROR_BUSY = 0x31,
  CES_ERROR_LAST = CES_ERROR_BUSY
};

/// reqNonce value meaning "server assigns nonce, use time-based dedup."
static constexpr uint32_t CES_NONCELESS = UINT32_MAX;

/// Time window for CES_NONCELESS time-based dedup. A request whose timestamp is
/// older than this is rejected as Stale. The settlement give-up deadline binds
/// to it: a retry past this window can no longer be accepted by the receiver.
static constexpr uint64_t CES_NONCELESS_DEDUP_WINDOW_US = 3600ULL * 1000000;

/// How far ahead of the receiver's clock a CES_NONCELESS timestamp may be.
static constexpr uint64_t CES_NONCELESS_FUTURE_DRIFT_US = 300ULL * 1000000;

/// A client gets a new MINX ticket (handshake) before it sends with a ticket
/// older than this. A MINX server keeps an issued ticket for at least 60 s.
static constexpr uint64_t CES_SERVER_TICKET_REFRESH_SECS = 15;

/// Microseconds since epoch (UTC). Used for dedup time fields.
inline uint64_t getMicrosSinceEpoch() {
  return static_cast<uint64_t>(
    std::chrono::duration_cast<std::chrono::microseconds>(
      std::chrono::system_clock::now().time_since_epoch()).count());
}

/// Microseconds of a clock that never jumps. For durations, and for the clock of a
/// Rudp: a step of the time of the day would end its channels and bill hours.
inline uint64_t getMonotonicMicros() {
  return static_cast<uint64_t>(
    std::chrono::duration_cast<std::chrono::microseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count());
}

// Heap-backed CES wire-bytes type. Defined here (alongside Hash /
// HashPrefix / HashTail) because half the codebase references it as a
// data type — function signatures, struct members — without needing
// the active read/write wrapper. The wrapper (ces::Buffer) lives in
// ces/buffer.h; include that when you want put/get/peek/poke methods.
//
// The MTU-bounded stack-vector wire-payload type is minx::Bytes; use
// that explicitly when you specifically want the 1280-cap
// static_vector for UDP packet construction.
using Bytes = std::vector<uint8_t>;
using Hash = minx::Hash;
using HashTail = std::array<uint8_t, 24>;
using HashPrefix = std::array<uint8_t, 8>;
// The peer table takes no longer address (Resolver::isHostPort).
using PeerAddr = std::array<uint8_t, 300>;

// 48-bit integers stored in 6 bytes, little-endian. Account balances use these
// (see account.h) so the two 64-bit balance fields shed 4 bytes total, making
// room for a 32-bit field while the account row stays one cache line. The
// public accessors keep their int64/uint64 signatures, so call sites are
// unchanged; only the storage narrows. Arithmetic is done in 64 bits: get()
// widens (sign-extending for Int48), set() writes the low 6 bytes. No standard
// or Boost type packs to 6 bytes (they target width, not footprint), so this
// small type is the right tool, same weight as HashTail.
static_assert(std::endian::native == std::endian::little,
              "Int48/UInt48 assume a little-endian host");

class Int48 {
public:
  Int48() : b_{} {}
  Int48(int64_t v) { set(v); }
  int64_t get() const {
    uint64_t raw = 0;
    std::memcpy(&raw, b_, 6);
    return static_cast<int64_t>(raw << 16) >> 16;  // sign-extend bit 47
  }
  void set(int64_t v) {
    assert(v >= -(int64_t(1) << 47) && v < (int64_t(1) << 47));
    std::memcpy(b_, &v, 6);                         // low 6 bytes
  }
  std::strong_ordering operator<=>(const Int48& o) const { return get() <=> o.get(); }
  bool operator==(const Int48& o) const { return get() == o.get(); }
private:
  uint8_t b_[6];
};

class UInt48 {
public:
  UInt48() : b_{} {}
  UInt48(uint64_t v) { set(v); }
  uint64_t get() const {
    uint64_t raw = 0;
    std::memcpy(&raw, b_, 6);
    return raw;
  }
  void set(uint64_t v) {
    assert(v < (uint64_t(1) << 48));
    std::memcpy(b_, &v, 6);
  }
  std::strong_ordering operator<=>(const UInt48& o) const { return get() <=> o.get(); }
  bool operator==(const UInt48& o) const { return get() == o.get(); }
private:
  uint8_t b_[6];
};

// Ledger balance range: account balances are stored in 48 bits, capping an
// account at 2^47-1 raw units (~1.4M whole credits). Credit paths saturate
// here instead of at INT64_MAX so a credit can never overflow the field.
constexpr int64_t BALANCE_MAX = (int64_t(1) << 47) - 1;
constexpr int64_t BALANCE_MIN = -(int64_t(1) << 47);

// True if crediting `amount` onto a non-negative balance would exceed the
// int48 cap. Value-movement ops (transfer/buy/cross/VM) reject rather than
// saturate, or the moved credits vanish (a conservation break). Payment
// accounts (balance < 0) never take a plain credit, so this returns false.
inline bool creditWouldOverflow(int64_t balance, uint64_t amount) {
  return balance >= 0 && amount > static_cast<uint64_t>(BALANCE_MAX - balance);
}

// CES_OK when an account with this balance takes `amount`, else the error. A
// payment account (a balance below 0) takes its own amount only, which settles
// it.
inline uint8_t creditError(int64_t balance, uint64_t amount) {
  if (balance < 0)
    return amount == static_cast<uint64_t>(-balance)
             ? CES_OK : CES_ERROR_WRONG_PAYMENT_AMOUNT;
  return creditWouldOverflow(balance, amount) ? CES_ERROR_BALANCE_OVERFLOW
                                              : CES_OK;
}

inline bool balanceCovers(int64_t balance, uint64_t amount) {
  return balance >= 0 && static_cast<uint64_t>(balance) >= amount;
}

inline HashPrefix getHashPrefix(const Hash& full_hash) {
  HashPrefix prefix;
  std::copy(full_hash.begin(), full_hash.begin() + 8, prefix.begin());
  return prefix;
}

inline HashTail getHashTail(const Hash& full_hash) {
  HashTail tail;
  std::copy(full_hash.begin() + 8, full_hash.end(), tail.begin());
  return tail;
}

inline Hash getHash(const HashPrefix& prefix, const HashTail& tail) {
  Hash full_hash;
  std::copy(prefix.begin(), prefix.end(), full_hash.begin());
  std::copy(tail.begin(), tail.end(), full_hash.begin() + 8);
  return full_hash;
}

inline void hashPrefixToString(const HashPrefix& src, std::string& dest,
                               bool upper = false) {
  dest.resize(16);
  logkv::encodeHex(dest.data(), dest.size(),
                   reinterpret_cast<const char*>(src.data()), src.size(),
                   upper);
}

inline std::string hashPrefixToString(const HashPrefix& src,
                                      bool upper = false) {
  std::string dest(16, '\0');
  logkv::encodeHex(dest.data(), dest.size(),
                   reinterpret_cast<const char*>(src.data()), src.size(),
                   upper);
  return dest;
}

// ---- Error code to human-readable string ----

inline const char* errorString(uint8_t code) {
  switch (code) {
  case CES_OK:                                     return "CES_OK";
  case CES_ERROR_ORIGIN_NOT_FOUND:                 return "CES_ERROR_ORIGIN_NOT_FOUND";
  case CES_ERROR_WRONG_NONCE:                      return "CES_ERROR_WRONG_NONCE";
  case CES_ERROR_INSUFFICIENT_BALANCE:             return "CES_ERROR_INSUFFICIENT_BALANCE";
  case CES_ERROR_INSUFFICIENT_BALANCE_WITH_CREATE: return "CES_ERROR_INSUFFICIENT_BALANCE_WITH_CREATE";
  case CES_ERROR_INVALID_TARGET_ACCOUNT:           return "CES_ERROR_INVALID_TARGET_ACCOUNT";
  case CES_ERROR_WRONG_TARGET_ACCOUNT:             return "CES_ERROR_WRONG_TARGET_ACCOUNT";
  case CES_ERROR_WRONG_PAYMENT_AMOUNT:             return "CES_ERROR_WRONG_PAYMENT_AMOUNT";
  case CES_ERROR_ASSET_EXISTS:                     return "CES_ERROR_ASSET_EXISTS";
  case CES_ERROR_ASSET_NOT_FOUND:                  return "CES_ERROR_ASSET_NOT_FOUND";
  case CES_ERROR_NOT_OWNER:                        return "CES_ERROR_NOT_OWNER";
  case CES_ERROR_NOT_FOR_SALE:                     return "CES_ERROR_NOT_FOR_SALE";
  case CES_ERROR_INSUFFICIENT_PAYMENT:             return "CES_ERROR_INSUFFICIENT_PAYMENT";
  case CES_ERROR_TIMEOUT:                          return "CES_ERROR_TIMEOUT";
  case CES_ERROR_INTERNAL:                         return "CES_ERROR_INTERNAL";
  case CES_ERROR_TARGET_NOT_FOUND:                 return "CES_ERROR_TARGET_NOT_FOUND";
  case CES_ERROR_UNKNOWN_PEER:                     return "CES_ERROR_UNKNOWN_PEER";
  case CES_ERROR_QUEUE_FULL:                       return "CES_ERROR_QUEUE_FULL";
  case CES_ERROR_VM_FAILED:                        return "CES_ERROR_VM_FAILED";
  case CES_ERROR_DISABLED:                         return "CES_ERROR_DISABLED";
  case CES_ERROR_ALLOWANCE_EXCEEDED:               return "CES_ERROR_ALLOWANCE_EXCEEDED";
  case CES_ERROR_PROTO_REJECTED:                   return "CES_ERROR_PROTO_REJECTED";
  case CES_ERROR_FILE_NOT_FOUND:                   return "CES_ERROR_FILE_NOT_FOUND";
  case CES_ERROR_FILE_EXISTS:                      return "CES_ERROR_FILE_EXISTS";
  case CES_ERROR_BAD_NAME:                         return "CES_ERROR_BAD_NAME";
  case CES_ERROR_PATH_CONFLICT:                    return "CES_ERROR_PATH_CONFLICT";
  case CES_ERROR_STORE_FULL:                       return "CES_ERROR_STORE_FULL";
  case CES_ERROR_COMPUTE_DISABLED:                 return "CES_ERROR_COMPUTE_DISABLED";
  case CES_ERROR_COMPUTE_NO_FILE_HANDLER:          return "CES_ERROR_COMPUTE_NO_FILE_HANDLER";
  case CES_ERROR_COMPUTE_FUND_TOO_LOW:             return "CES_ERROR_COMPUTE_FUND_TOO_LOW";
  case CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND:       return "CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND";
  case CES_ERROR_COMPUTE_MAX_INSTANCES:            return "CES_ERROR_COMPUTE_MAX_INSTANCES";
  case CES_ERROR_NOT_LISTENING:                    return "CES_ERROR_NOT_LISTENING";
  case CES_ERROR_IMMUTABLE:                        return "CES_ERROR_IMMUTABLE";
  case CES_ERROR_BAD_INPUT:                        return "CES_ERROR_BAD_INPUT";
  case CES_ERROR_BALANCE_OVERFLOW:                 return "CES_ERROR_BALANCE_OVERFLOW";
  case CES_ERROR_ALIAS_NOT_FOUND:                  return "CES_ERROR_ALIAS_NOT_FOUND";
  case CES_ERROR_KEYNAME_TAKEN:                    return "CES_ERROR_KEYNAME_TAKEN";
  case CES_ERROR_KEYNAME_NOT_FOUND:                return "CES_ERROR_KEYNAME_NOT_FOUND";
  case CES_ERROR_HOOK_REJECTED:                    return "CES_ERROR_HOOK_REJECTED";
  case CES_ERROR_HOOK_TARGET:                      return "CES_ERROR_HOOK_TARGET";
  case CES_ERROR_UNSUPPORTED:                      return "CES_ERROR_UNSUPPORTED";
  case CES_ERROR_UNREACHABLE:                      return "CES_ERROR_UNREACHABLE";
  case CES_ERROR_CONNECTION_LOST:                  return "CES_ERROR_CONNECTION_LOST";
  case CES_ERROR_COMPUTE_CODE_MISMATCH:            return "CES_ERROR_COMPUTE_CODE_MISMATCH";
  case CES_ERROR_COMPUTE_SERVICE_OFFLINE:          return "CES_ERROR_COMPUTE_SERVICE_OFFLINE";
  case CES_ERROR_PRICE_TOO_HIGH:                   return "CES_ERROR_PRICE_TOO_HIGH";
  case CES_ERROR_QUARANTINED:                      return "CES_ERROR_QUARANTINED";
  case CES_ERROR_STALE_HEAD:                       return "CES_ERROR_STALE_HEAD";
  case CES_ERROR_BUSY:                             return "CES_ERROR_BUSY";
  default:                                         return "UNKNOWN_ERROR";
  }
}

// ---- Asset balance (days + flag bits) ----
// The uint16_t balance field encodes:
//   bit 15    = private (hide content from unauthorized queries)
//   bit 14    = asset-owned (the owner field is the managedOwnerId of a program,
//               not an account prefix)
//   bit 13    = immutable (content/value cannot be changed; once set, cannot be unset)
//   bit 12    = owner-pays (daily rent auto-funds from the owner account once the
//               prepaid days run out; a 0-day owner-pays asset stays alive while
//               the owner can pay and dies the day it cannot)
//   bits 0-11 = days remaining (max 4095 ~= 11 years)
//
// IMMUTABLE seals content only. Owner, price, and rent (days) can still
// be updated, transferred, and funded on an immutable asset -- only the
// 210-byte content array is locked. Programs reading a raw balance must mask
// with 0x0FFF for the day count; the top four bits are flags.
inline bool isAssetPrivate(uint16_t balance) { return balance & 0x8000; }
inline bool isAssetOwned(uint16_t balance) { return balance & 0x4000; }
inline bool isAssetImmutable(uint16_t balance) { return balance & 0x2000; }
inline bool isAssetOwnerPays(uint16_t balance) { return balance & 0x1000; }
inline uint16_t assetDays(uint16_t balance) { return balance & 0x0FFF; }

// The top bit of the stored price of an asset marks content that its owner did
// not write (Asset::isForeign). No account can hold that many credits, so a
// price stops below it.
constexpr uint32_t ASSET_FOREIGN = 0x80000000u;
constexpr uint32_t ASSET_PRICE_MAX = ASSET_FOREIGN - 1;
inline uint16_t assetBalance(uint16_t days, bool priv,
                             bool assetOwned = false,
                             bool immutable = false,
                             bool ownerPays = false) {
  return static_cast<uint16_t>(
    (priv ? 0x8000 : 0) |
    (assetOwned ? 0x4000 : 0) |
    (immutable ? 0x2000 : 0) |
    (ownerPays ? 0x1000 : 0) |
    (days & 0x0FFF));
}
// The bit spends the credits of the owner, so it does not go with an asset to
// an owner who signed nothing.
inline uint16_t clearOwnerPays(uint16_t balance) {
  return static_cast<uint16_t>(balance & ~0x1000);
}

// ---- Price conversion utilities ----
// Asset prices are stored as uint32_t; real cost = storedPrice * PRICE_UNIT.
// PRICE_UNIT matches the currency display divisor (1.00000000 = 100,000,000).
// The minimum non-zero price is 1 whole credit (100,000,000 internal units).
// The price in the interface is an integer number of whole credits.

constexpr uint64_t PRICE_UNIT = 100'000'000ULL;
constexpr uint64_t PRICE_MAX = static_cast<uint64_t>(UINT32_MAX) * PRICE_UNIT;

// Default CES server UDP port.
constexpr uint16_t DEFAULT_PORT = 53830;

// Autoexec key pattern: assets whose key matches this magic in bytes 8..15
// hold signed CesRunAsset packets executed on server boot.
constexpr uint64_t AUTOEXEC_KEY_MAGIC = 0xCE5C40E70000ULL;

// The conventional CesPlex rpc_port: the main port + 1. Not a compiled-in
// default (rpc_port = 0 stays the master off-switch); this is the number
// clients assume when an address names no port (cwb's file:// compute://
// lua:// default here), and the one configs should serve on. Both ports sit
// in the IANA dynamic range (49152-65535, RFC 6335), never assigned.
constexpr uint16_t DEFAULT_RPC_PORT = 53831;

// L2 call (SYS_L2_CALL and the builtin:compute CALL verb): a paid memo
// delivered into a live L2 program, plus its reply. Both memo and reply ride
// CesPlex/RUDP, so neither is packet-bounded; a client can send a large memo
// and receive a large reply. The VM's own send and receive are far smaller:
// it builds its blob in inline io memory and receives the reply truncated into
// its input window (CES_L2_CALL_VM_REPLY).
constexpr uint32_t CES_L2_CALL_MAX_MEMO  = 64u * 1024;  // request memo ceiling
constexpr uint32_t CES_L2_CALL_MAX_REPLY = 64u * 1024;  // reply ceiling
constexpr uint32_t CES_L2_CALL_VM_REPLY  = 512;         // VM reply truncation

// Convert a user-facing price (whole credits) to stored form.
// Returns 0 on success, non-zero on validation failure.
// out receives the stored price on success.
inline int validatePrice(uint64_t wholeCredits, uint32_t& out) {
  if (wholeCredits == 0) { out = 0; return 0; }
  if (wholeCredits > UINT32_MAX) return 2;  // too high
  out = static_cast<uint32_t>(wholeCredits);
  return 0;
}

// Convert stored price back to real credits (internal units).
constexpr uint64_t storedToRealPrice(uint32_t stored) {
  return static_cast<uint64_t>(stored) * PRICE_UNIT;
}

} // namespace ces

namespace std {
template <> struct hash<ces::HashPrefix> {
  std::size_t operator()(const ces::HashPrefix& key) const noexcept {
    uint64_t raw_val;
    std::memcpy(&raw_val, key.data(), sizeof(uint64_t));
    return std::hash<uint64_t>{}(raw_val);
  }
};
} // namespace std
