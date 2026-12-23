#pragma once

#include <ces/asset.h>
#include <ces/alias.h>
#include <ces/keys.h>
#include <ces/types.h>
#include <minx/buffer.h>
#include <minx/types.h>

#include <logkv/autoser.h>
#include <logkv/autoser/bytes.h>
#include <logkv/autoser/associative.h>

#include <limits>
#include <map>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace ces {

// ============================================================================

#define CES_FIELD_DECL(type, name) type name{};
#define CES_FIELD_SIZE(type, name) +sizeof(type)
#define CES_FIELD_PUT(type, name) buf.put(name);
#define CES_FIELD_GET(type, name) name = buf.get<type>();

#define CES_DECLARE_FIELDS(MACRO) MACRO(CES_FIELD_DECL)
#define CES_CALC_SIZE(MACRO) (0 MACRO(CES_FIELD_SIZE))
#define CES_WRITE_FIELDS(buf, MACRO) MACRO(CES_FIELD_PUT)
#define CES_READ_FIELDS(buf, MACRO) MACRO(CES_FIELD_GET)

// ============================================================================

#define CES_INJECT_FIXED_SIGNED_PAYLOAD(MACRO)                                 \
  static constexpr size_t SIZE = 1 + CES_CALC_SIZE(MACRO) + sizeof(Signature); \
  size_t getPayloadSize() const { return CES_CALC_SIZE(MACRO); }               \
  void writePayload(minx::Buffer& buf) {                                       \
    (void)buf; CES_WRITE_FIELDS(buf, MACRO) }                                  \
  void readPayload(minx::ConstBuffer& buf) {                                   \
    (void)buf; CES_READ_FIELDS(buf, MACRO) }

#define CES_INJECT_FIXED_UNSIGNED_PAYLOAD(MACRO)                               \
  static constexpr size_t SIZE = 1 + CES_CALC_SIZE(MACRO);                     \
  size_t getPayloadSize() const { return CES_CALC_SIZE(MACRO); }               \
  void writePayload(minx::Buffer& buf) const {                                 \
    (void)buf; CES_WRITE_FIELDS(buf, MACRO) }                                  \
  void readPayload(minx::ConstBuffer& buf) {                                   \
    (void)buf; CES_READ_FIELDS(buf, MACRO) }

// ============================================================================

#define CES_INJECT_SIGNED_METHODS(OpCode)                                      \
  minx::Bytes toBytes(KeyPair& k) {                                            \
    size_t payloadSz = this->getPayloadSize();                                 \
    minx::Bytes bytes(1 + payloadSz + sizeof(sig));                            \
    minx::Buffer buf(bytes);                                                   \
    buf.put<uint8_t>(OpCode);                                                  \
    this->writePayload(buf);                                                   \
    sig = k.signData(bytes.data(), 1 + payloadSz);                             \
    buf.put(sig);                                                              \
    return bytes;                                                              \
  }                                                                            \
  void fromBytes(const minx::Bytes& bytes) {                                   \
    minx::ConstBuffer buf(bytes);                                              \
    if (buf.get<uint8_t>() != OpCode)                                          \
      throw std::runtime_error("wrong code");                                  \
    this->readPayload(buf);                                                    \
    sig = buf.get<Signature>();                                                \
  }                                                                            \
  bool verifySignature(const minx::Bytes& originalBytes, const PublicKey& pk)  \
    const {                                                                    \
    size_t expectedSz = 1 + this->getPayloadSize() + sizeof(sig);              \
    if (originalBytes.size() != expectedSz)                                    \
      return false;                                                            \
    return pk.verifySignature(originalBytes.data(), expectedSz - sizeof(sig),  \
                              sig);                                            \
  }                                                                            \
  bool fromBytes(const minx::Bytes& bytes, const PublicKey& pk) {              \
    this->fromBytes(bytes);                                                    \
    return this->verifySignature(bytes, pk);                                   \
  }

#define CES_INJECT_UNSIGNED_METHODS(OpCode)                                    \
  minx::Bytes toBytes() const {                                                \
    minx::Bytes bytes(1 + this->getPayloadSize());                             \
    minx::Buffer buf(bytes);                                                   \
    buf.put<uint8_t>(OpCode);                                                  \
    this->writePayload(buf);                                                   \
    return bytes;                                                              \
  }                                                                            \
  void fromBytes(const minx::Bytes& bytes) {                                   \
    minx::ConstBuffer buf(bytes);                                              \
    if (buf.get<uint8_t>() != OpCode)                                          \
      throw std::runtime_error("wrong code");                                  \
    this->readPayload(buf);                                                    \
  }

// ============================================================================

// --- CES_TRANSFER (safe: fail if dest not found) ---
#define CES_TRANSFER_FIELDS(X)                                                 \
  X(Hash, originId) X(HashPrefix, serverId)                                    \
  X(uint32_t, reqNonce) X(Hash, destKey) X(uint64_t, amount)

struct CesTransfer {
  CES_DECLARE_FIELDS(CES_TRANSFER_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_TRANSFER_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_TRANSFER)
};

// --- CES_TRANSFER_RESULT ---
#define CES_TRANSFER_RESULT_FIELDS(X)                                          \
  X(HashPrefix, originId)                                                      \
  X(uint32_t, reqNonce) X(HashPrefix, destId) X(uint64_t, amount)              \
    X(int64_t, originNewBalance) X(uint8_t, rcode)

struct CesTransferResult {
  CES_DECLARE_FIELDS(CES_TRANSFER_RESULT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_TRANSFER_RESULT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_TRANSFER_RESULT)
};

// --- CES_OPEN_TRANSFER (auto-create dest if not found) ---
#define CES_OPEN_TRANSFER_FIELDS(X)                                            \
  X(Hash, originId) X(HashPrefix, serverId)                                    \
  X(uint32_t, reqNonce) X(Hash, destKey) X(uint64_t, amount)                   \
    X(uint64_t, time)

struct CesOpenTransfer {
  CES_DECLARE_FIELDS(CES_OPEN_TRANSFER_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_OPEN_TRANSFER_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_OPEN_TRANSFER)
};

#define CES_OPEN_TRANSFER_RESULT_FIELDS(X)                                     \
  X(HashPrefix, originId)                                                      \
  X(uint32_t, reqNonce) X(HashPrefix, destId) X(uint64_t, amount)              \
    X(int64_t, originNewBalance) X(uint8_t, rcode)

struct CesOpenTransferResult {
  CES_DECLARE_FIELDS(CES_OPEN_TRANSFER_RESULT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_OPEN_TRANSFER_RESULT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_OPEN_TRANSFER_RESULT)
};

// --- CES_CREATE_PAYMENT (create payment account with negative balance) ---
#define CES_CREATE_PAYMENT_FIELDS(X)                                           \
  X(Hash, originId) X(HashPrefix, serverId)                                    \
  X(uint32_t, reqNonce) X(Hash, destKey) X(uint64_t, amount)                   \
    X(uint8_t, days)

struct CesCreatePayment {
  CES_DECLARE_FIELDS(CES_CREATE_PAYMENT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_CREATE_PAYMENT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_CREATE_PAYMENT)
};

#define CES_CREATE_PAYMENT_RESULT_FIELDS(X)                                    \
  X(HashPrefix, originId)                                                      \
  X(uint32_t, reqNonce) X(HashPrefix, destId) X(uint64_t, amount)              \
    X(int64_t, originNewBalance) X(uint8_t, rcode)

struct CesCreatePaymentResult {
  CES_DECLARE_FIELDS(CES_CREATE_PAYMENT_RESULT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_CREATE_PAYMENT_RESULT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_CREATE_PAYMENT_RESULT)
};

// --- CES_CROSS_TRANSFER (inter-server transfer via peer) ---
struct CesCrossTransfer {
  Hash originId;
  HashPrefix serverId{};
  uint32_t reqNonce;
  Hash destKey;
  uint64_t amount;
  std::string destServer; // peer server address (host:port)
  Signature sig{};

  size_t getPayloadSize() const {
    return sizeof(originId) + sizeof(serverId) + sizeof(reqNonce) +
           sizeof(destKey) + sizeof(amount) + 1 + destServer.size();
  }

  void writePayload(minx::Buffer& buf) {
    if (destServer.size() > 255)
      throw std::runtime_error("destServer too long");
    buf.put(originId);
    buf.put(serverId);
    buf.put(reqNonce);
    buf.put(destKey);
    buf.put(amount);
    buf.put(static_cast<uint8_t>(destServer.size()));
    buf.putBytes(std::span<const uint8_t>(
      reinterpret_cast<const uint8_t*>(destServer.data()), destServer.size()));
  }

  void readPayload(minx::ConstBuffer& buf) {
    originId = buf.get<Hash>();
    serverId = buf.get<HashPrefix>();
    reqNonce = buf.get<uint32_t>();
    destKey = buf.get<Hash>();
    amount = buf.get<uint64_t>();
    uint8_t len = buf.get<uint8_t>();
    destServer = buf.getBytes<std::string>(len);
  }
  CES_INJECT_SIGNED_METHODS(CES_CROSS_TRANSFER)
};

#define CES_CROSS_TRANSFER_RESULT_FIELDS(X)                                    \
  X(HashPrefix, originId)                                                      \
  X(uint32_t, reqNonce) X(uint64_t, amount)                                    \
    X(int64_t, originNewBalance) X(uint8_t, rcode)

struct CesCrossTransferResult {
  CES_DECLARE_FIELDS(CES_CROSS_TRANSFER_RESULT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_CROSS_TRANSFER_RESULT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_CROSS_TRANSFER_RESULT)
};

// --- CES_GOSSIP (flood/route a message across the server mesh) ---
// Re-signed each hop: originId is the immediate sender (the client at hop 0,
// the relaying server after), serverId binds this copy to its next-hop
// recipient. authorId and msgId are the original broadcaster and a dedup id,
// carried unchanged across hops. No signature covers the author: it is a claim
// of the first sender, and programs do not get it. budget decrements per hop.
// dest all-zero = broadcast to everyone, otherwise a targeted route.
struct CesGossip {
  Hash originId;
  HashPrefix serverId{};
  uint32_t reqNonce;
  Hash authorId;
  Hash msgId;
  Hash dest;
  uint64_t budget;
  uint64_t time = 0; // UTC epoch microseconds (staleness)
  ces::Bytes msg;    // up to 1024 bytes

  size_t getPayloadSize() const {
    return sizeof(originId) + sizeof(serverId) + sizeof(reqNonce) +
           sizeof(authorId) + sizeof(msgId) + sizeof(dest) + sizeof(budget) +
           sizeof(time) + 2 + msg.size();
  }

  void writePayload(minx::Buffer& buf) {
    buf.put(originId);
    buf.put(serverId);
    buf.put(reqNonce);
    buf.put(authorId);
    buf.put(msgId);
    buf.put(dest);
    buf.put(budget);
    buf.put(time);
    buf.put(static_cast<uint16_t>(msg.size()));
    buf.putBytes(msg);
  }

  void readPayload(minx::ConstBuffer& buf) {
    originId = buf.get<Hash>();
    serverId = buf.get<HashPrefix>();
    reqNonce = buf.get<uint32_t>();
    authorId = buf.get<Hash>();
    msgId = buf.get<Hash>();
    dest = buf.get<Hash>();
    budget = buf.get<uint64_t>();
    time = buf.get<uint64_t>();
    uint16_t len = buf.get<uint16_t>();
    if (len > 1024) len = 1024;
    msg = buf.getBytes<ces::Bytes>(len);
  }

  Signature sig{};
  CES_INJECT_SIGNED_METHODS(CES_GOSSIP)
};

struct CesGossipResult {
  HashPrefix originId{};
  uint8_t rcode = 0;
  // Amount the receiver actually drained from the sender's reserve for this hop
  // (leg 2). The sender credits this same amount to the receiver's reserve on
  // itself (leg 1) when the ack lands -- so the per-hop value move is conserved,
  // and a lost/timed-out ack leaves paid=0 on the sender side: a burn, never a
  // mint. Zero on a free hop, an unpaid drop, or a deduped cycle copy.
  uint64_t paid = 0;
  Signature sig{};

  size_t getPayloadSize() const {
    return sizeof(originId) + sizeof(rcode) + sizeof(paid);
  }

  void writePayload(minx::Buffer& buf) {
    buf.put(originId);
    buf.put(rcode);
    buf.put(paid);
  }

  void readPayload(minx::ConstBuffer& buf) {
    originId = buf.get<HashPrefix>();
    rcode = buf.get<uint8_t>();
    paid = buf.get<uint64_t>();
  }

  CES_INJECT_SIGNED_METHODS(CES_GOSSIP_RESULT)
};

// --- CES_RUN_ASSET ---
struct CesRunAsset {
  Hash originId;
  HashPrefix serverId{};
  uint32_t reqNonce;
  Hash assetId;
  uint64_t budget;
  // Per-run cap on caller-account debits (transfers, asset purchases, protocol
  // fees) inside the VM. UINT64_MAX = no enforcement (the default).
  uint64_t allowance = std::numeric_limits<uint64_t>::max();
  uint64_t time = 0; // UTC epoch microseconds (required for CES_NONCELESS dedup)
  ces::Bytes input; // up to 1024 bytes
  Signature sig{};

  size_t getPayloadSize() const {
    return sizeof(originId) + sizeof(serverId) + sizeof(reqNonce) +
           sizeof(assetId) + sizeof(budget) + sizeof(allowance) +
           sizeof(time) + 2 + input.size();
  }

  void writePayload(minx::Buffer& buf) {
    buf.put(originId);
    buf.put(serverId);
    buf.put(reqNonce);
    buf.put(assetId);
    buf.put(budget);
    buf.put(allowance);
    buf.put(time);
    buf.put(static_cast<uint16_t>(input.size()));
    buf.putBytes(input);
  }

  void readPayload(minx::ConstBuffer& buf) {
    originId = buf.get<Hash>();
    serverId = buf.get<HashPrefix>();
    reqNonce = buf.get<uint32_t>();
    assetId = buf.get<Hash>();
    budget = buf.get<uint64_t>();
    allowance = buf.get<uint64_t>();
    time = buf.get<uint64_t>();
    uint16_t len = buf.get<uint16_t>();
    if (len > 1024) len = 1024;
    input = buf.getBytes<ces::Bytes>(len);
  }
  CES_INJECT_SIGNED_METHODS(CES_RUN_ASSET)
};

struct CesRunAssetResult {
  HashPrefix originId;
  uint32_t reqNonce;
  uint8_t rcode;
  uint64_t vmError;
  uint64_t budgetUsed;
  // Allowance consumed by caller-side spending (transfer amounts,
  // purchase prices). Always 0 when allowance was set to the
  // unlimited sentinel, and for a failed run, which spends nothing.
  // Distinct from budgetUsed, which covers gas and protocol fees.
  uint64_t allowanceUsed;
  ces::Bytes output; // up to 1024 bytes
  Signature sig{};

  size_t getPayloadSize() const {
    return sizeof(originId) + sizeof(reqNonce) + sizeof(rcode) +
           sizeof(vmError) + sizeof(budgetUsed) + sizeof(allowanceUsed) +
           2 + output.size();
  }

  void writePayload(minx::Buffer& buf) {
    buf.put(originId);
    buf.put(reqNonce);
    buf.put(rcode);
    buf.put(vmError);
    buf.put(budgetUsed);
    buf.put(allowanceUsed);
    buf.put(static_cast<uint16_t>(output.size()));
    buf.putBytes(output);
  }

  void readPayload(minx::ConstBuffer& buf) {
    originId = buf.get<HashPrefix>();
    reqNonce = buf.get<uint32_t>();
    rcode = buf.get<uint8_t>();
    vmError = buf.get<uint64_t>();
    budgetUsed = buf.get<uint64_t>();
    allowanceUsed = buf.get<uint64_t>();
    uint16_t len = buf.get<uint16_t>();
    if (len > 1024) len = 1024;
    output = buf.getBytes<ces::Bytes>(len);
  }
  CES_INJECT_SIGNED_METHODS(CES_RUN_ASSET_RESULT)
};

// --- CES_BULK_TRANSFER ---
struct BulkTransferItem {
  Hash destKey;
  uint64_t amount;
  static constexpr size_t SIZE =
    sizeof(destKey) + sizeof(amount);
};

struct CesBulkTransfer {
  Hash originId;
  HashPrefix serverId{};
  uint32_t reqNonce;
  uint8_t count;
  std::vector<BulkTransferItem> transfers;
  Signature sig{};

  static constexpr size_t MAX_ITEMS = 20;

  size_t getPayloadSize() const {
    return sizeof(originId) + sizeof(serverId) + sizeof(reqNonce) +
           sizeof(count) + transfers.size() * BulkTransferItem::SIZE;
  }

  void writePayload(minx::Buffer& buf) {
    if (transfers.size() > MAX_ITEMS)
      throw std::runtime_error("too many items");
    count = static_cast<uint8_t>(transfers.size());
    buf.put(originId);
    buf.put(serverId);
    buf.put(reqNonce);
    buf.put(count);
    for (const auto& item : transfers) {
      buf.put(item.destKey);
      buf.put(item.amount);
    }
  }

  void readPayload(minx::ConstBuffer& buf) {
    originId = buf.get<Hash>();
    serverId = buf.get<HashPrefix>();
    reqNonce = buf.get<uint32_t>();
    count = buf.get<uint8_t>();
    if (count > MAX_ITEMS)
      throw std::runtime_error("too many items");
    transfers.clear();
    transfers.reserve(count);
    for (size_t i = 0; i < count; ++i) {
      BulkTransferItem item;
      item.destKey = buf.get<Hash>();
      item.amount = buf.get<uint64_t>();
      transfers.push_back(item);
    }
  }
  CES_INJECT_SIGNED_METHODS(CES_BULK_TRANSFER)
};

#define CES_BULK_TRANSFER_RESULT_FIELDS(X)                                     \
  X(HashPrefix, originId)                                                      \
  X(uint32_t, reqNonce) X(uint8_t, rcode) X(uint8_t, successfulCount)          \
    X(int64_t, originNewBalance)

struct CesBulkTransferResult {
  CES_DECLARE_FIELDS(CES_BULK_TRANSFER_RESULT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_BULK_TRANSFER_RESULT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_BULK_TRANSFER_RESULT)
};

// --- CES_QUERY_ACCOUNT (Custom Validation) ---
#define CES_QUERY_ACCOUNT_FIELDS(X)                                            \
  X(Hash, originId) X(HashPrefix, serverId)                                    \
  X(uint32_t, reqNonce) X(HashPrefix, queryId) X(uint8_t, items)

struct CesQueryAccount {
  CES_DECLARE_FIELDS(CES_QUERY_ACCOUNT_FIELDS)
  Signature sig{};
  static constexpr size_t MAX_ITEMS = 24;
  static constexpr size_t SIZE =
    1 + CES_CALC_SIZE(CES_QUERY_ACCOUNT_FIELDS) + sizeof(Signature);

  size_t getPayloadSize() const {
    return CES_CALC_SIZE(CES_QUERY_ACCOUNT_FIELDS);
  }
  void writePayload(minx::Buffer& buf) {
    if (items >= MAX_ITEMS)
      throw std::runtime_error("too many items");
    CES_WRITE_FIELDS(buf, CES_QUERY_ACCOUNT_FIELDS)
  }
  void readPayload(minx::ConstBuffer& buf) {
    CES_READ_FIELDS(buf, CES_QUERY_ACCOUNT_FIELDS)
    if (items >= MAX_ITEMS)
      throw std::runtime_error("too many items");
  }
  CES_INJECT_SIGNED_METHODS(CES_QUERY_ACCOUNT)
};

// --- ACCOUNT ENTRY & RESULT (Dynamic Size) ---
struct AccountEntry {
  Hash key;
  int64_t balance;
  uint32_t nonce;
  HashPrefix lastXferDest;
  uint64_t lastXferAmount;
  uint32_t lastXferTime;
  static constexpr size_t SIZE = sizeof(key) + sizeof(balance) + sizeof(nonce) +
                                 sizeof(lastXferDest) + sizeof(lastXferAmount) +
                                 sizeof(lastXferTime);
};

struct CesQueryAccountResult {
  HashPrefix originId;
  uint32_t reqNonce;
  HashPrefix queryId;
  uint8_t items;
  uint8_t rcode;
  std::vector<AccountEntry> accounts;
  Signature sig{};

  static constexpr size_t HEADER_SIZE =
    1 + sizeof(originId) + sizeof(reqNonce) + sizeof(queryId) + sizeof(items) +
    sizeof(rcode) + sizeof(sig);
  // The most accounts that fit one reply.
  static constexpr size_t MAX_ACCOUNTS =
    (minx::MAX_DATA_SIZE - HEADER_SIZE) / AccountEntry::SIZE;

  size_t getPayloadSize() const {
    size_t sz = sizeof(originId) + sizeof(reqNonce) + sizeof(queryId) +
                sizeof(items) + sizeof(rcode);
    if (rcode == CES_OK)
      sz += accounts.size() * AccountEntry::SIZE;
    return sz;
  }
  void writePayload(minx::Buffer& buf) {
    if (rcode == CES_OK) {
      if (accounts.empty())
        throw std::runtime_error("CES_OK response has no accounts");
      items = accounts.size() - 1;
    }
    buf.put(originId);
    buf.put(reqNonce);
    buf.put(queryId);
    buf.put(items);
    buf.put(rcode);
    if (rcode == CES_OK) {
      for (const auto& acc : accounts) {
        buf.put(acc.key);
        buf.put(acc.balance);
        buf.put(acc.nonce);
        buf.put(acc.lastXferDest);
        buf.put(acc.lastXferAmount);
        buf.put(acc.lastXferTime);
      }
    }
  }
  void readPayload(minx::ConstBuffer& buf) {
    originId = buf.get<HashPrefix>();
    reqNonce = buf.get<uint32_t>();
    queryId = buf.get<HashPrefix>();
    items = buf.get<uint8_t>();
    rcode = buf.get<uint8_t>();
    accounts.clear();
    if (rcode == CES_OK) {
      size_t count = static_cast<size_t>(items) + 1;
      accounts.reserve(count);
      for (size_t i = 0; i < count; ++i) {
        AccountEntry acc;
        acc.key = buf.get<Hash>();
        acc.balance = buf.get<int64_t>();
        acc.nonce = buf.get<uint32_t>();
        acc.lastXferDest = buf.get<HashPrefix>();
        acc.lastXferAmount = buf.get<uint64_t>();
        acc.lastXferTime = buf.get<uint32_t>();
        accounts.push_back(acc);
      }
    }
  }
  CES_INJECT_SIGNED_METHODS(CES_QUERY_ACCOUNT_RESULT)
};

// --- UNSIGNED QUERIES ---
#define CES_UNSIGNED_QUERY_ACCOUNT_FIELDS(X) X(HashPrefix, accountMapKey)
struct CesUnsignedQueryAccount {
  CES_DECLARE_FIELDS(CES_UNSIGNED_QUERY_ACCOUNT_FIELDS)
  CES_INJECT_FIXED_UNSIGNED_PAYLOAD(CES_UNSIGNED_QUERY_ACCOUNT_FIELDS)
  CES_INJECT_UNSIGNED_METHODS(CES_UNSIGNED_QUERY_ACCOUNT)
};

#define CES_UNSIGNED_QUERY_ACCOUNT_RESULT_FIELDS(X)                            \
  X(HashPrefix, queryId) X(int64_t, bal) X(uint32_t, nonce)                    \
  X(HashPrefix, lastXferDest) X(uint64_t, lastXferAmount)                      \
  X(uint32_t, lastXferTime) X(uint32_t, aliasId) X(HashTail, keyTail)
struct CesUnsignedQueryAccountResult {
  CES_DECLARE_FIELDS(CES_UNSIGNED_QUERY_ACCOUNT_RESULT_FIELDS)
  CES_INJECT_FIXED_UNSIGNED_PAYLOAD(CES_UNSIGNED_QUERY_ACCOUNT_RESULT_FIELDS)
  CES_INJECT_UNSIGNED_METHODS(CES_UNSIGNED_QUERY_ACCOUNT_RESULT)
};

// --- CES_QUERY_NONCE (free; the server signs the answer) ---
// A client numbers its next signed request with this answer. The answer repeats
// `challenge`, a random number of the client, so a copy of an old answer fails. With an
// old number, an old answer would fit the request too.
#define CES_QUERY_NONCE_FIELDS(X) X(HashPrefix, accountMapKey) X(uint64_t, challenge)
struct CesQueryNonce {
  CES_DECLARE_FIELDS(CES_QUERY_NONCE_FIELDS)
  CES_INJECT_FIXED_UNSIGNED_PAYLOAD(CES_QUERY_NONCE_FIELDS)
  CES_INJECT_UNSIGNED_METHODS(CES_QUERY_NONCE)
};

#define CES_QUERY_NONCE_RESULT_FIELDS(X)                                       \
  X(HashPrefix, accountMapKey) X(uint64_t, challenge) X(int64_t, balance)      \
  X(uint32_t, nonce)
struct CesQueryNonceResult {
  CES_DECLARE_FIELDS(CES_QUERY_NONCE_RESULT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_QUERY_NONCE_RESULT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_QUERY_NONCE_RESULT)
};

#define CES_UNSIGNED_QUERY_SOLUTION_FIELDS(X)                                  \
  X(uint64_t, time) X(Hash, solution)
struct CesUnsignedQuerySolution {
  CES_DECLARE_FIELDS(CES_UNSIGNED_QUERY_SOLUTION_FIELDS)
  CES_INJECT_FIXED_UNSIGNED_PAYLOAD(CES_UNSIGNED_QUERY_SOLUTION_FIELDS)
  CES_INJECT_UNSIGNED_METHODS(CES_UNSIGNED_QUERY_SOLUTION)
};

#define CES_UNSIGNED_QUERY_SOLUTION_RESULT_FIELDS(X)                           \
  X(Hash, querySolution) X(uint8_t, queryResult)
struct CesUnsignedQuerySolutionResult {
  CES_DECLARE_FIELDS(CES_UNSIGNED_QUERY_SOLUTION_RESULT_FIELDS)
  CES_INJECT_FIXED_UNSIGNED_PAYLOAD(CES_UNSIGNED_QUERY_SOLUTION_RESULT_FIELDS)
  CES_INJECT_UNSIGNED_METHODS(CES_UNSIGNED_QUERY_SOLUTION_RESULT)
};

// --- CES_PROVE_WORK_RESULT ---
#define CES_PROVE_WORK_RESULT_FIELDS(X)                                        \
  X(Hash, solution)                                                            \
  X(Hash, beneficiary) X(uint64_t, creditAmount) X(uint64_t, serverTime)
struct CesProveWorkResult {
  CES_DECLARE_FIELDS(CES_PROVE_WORK_RESULT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_PROVE_WORK_RESULT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_PROVE_WORK_RESULT)
};

// --- ASSET CREATION & UPDATES ---
#define CES_CREATE_ASSET_FIELDS(X)                                             \
  X(Hash, ownerId) X(HashPrefix, serverId)                                     \
  X(uint32_t, reqNonce) X(Hash, assetId) X(uint16_t, amount)                   \
    X(uint32_t, price) X(AssetData, content)
struct CesCreateAsset {
  CES_DECLARE_FIELDS(CES_CREATE_ASSET_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_CREATE_ASSET_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_CREATE_ASSET)
};

#define CES_CREATE_ASSET_RESULT_FIELDS(X)                                      \
  X(HashPrefix, ownerId)                                                       \
  X(uint32_t, reqNonce) X(Hash, assetId) X(uint16_t, amount)                   \
    X(uint32_t, price) X(uint8_t, rcode)
struct CesCreateAssetResult {
  CES_DECLARE_FIELDS(CES_CREATE_ASSET_RESULT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_CREATE_ASSET_RESULT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_CREATE_ASSET_RESULT)
};

// Atomic multi-cell allocation: create `count` account-owned cells at a
// caller-chosen prefix, keyed firstKey||0 .. firstKey||(count-1) (firstKey is
// prefix||0). Success means all cells exist; the caller already knows the
// handle (it picked the prefix), so nothing is echoed but a status.
#define CES_CREATE_ASSET_RANGE_FIELDS(X)                                       \
  X(Hash, ownerId) X(HashPrefix, serverId)                                     \
  X(uint32_t, reqNonce) X(Hash, firstKey) X(uint32_t, count)                   \
    X(uint16_t, days)
struct CesCreateAssetRange {
  CES_DECLARE_FIELDS(CES_CREATE_ASSET_RANGE_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_CREATE_ASSET_RANGE_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_CREATE_ASSET_RANGE)
};

#define CES_CREATE_ASSET_RANGE_RESULT_FIELDS(X)                                \
  X(HashPrefix, ownerId)                                                       \
  X(uint32_t, reqNonce) X(Hash, firstKey) X(uint8_t, rcode)
struct CesCreateAssetRangeResult {
  CES_DECLARE_FIELDS(CES_CREATE_ASSET_RANGE_RESULT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_CREATE_ASSET_RANGE_RESULT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_CREATE_ASSET_RANGE_RESULT)
};

#define CES_UPDATE_ASSET_FIELDS(X)                                             \
  X(Hash, ownerId) X(HashPrefix, serverId)                                     \
  X(uint32_t, reqNonce) X(Hash, assetId) X(HashPrefix, newOwnerId)             \
    X(uint32_t, price) X(AssetData, content)
struct CesUpdateAsset {
  CES_DECLARE_FIELDS(CES_UPDATE_ASSET_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_UPDATE_ASSET_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_UPDATE_ASSET)
};

#define CES_UPDATE_ASSET_RESULT_FIELDS(X)                                      \
  X(HashPrefix, ownerId)                                                       \
  X(uint32_t, reqNonce) X(Hash, assetId) X(HashPrefix, newOwnerId)             \
    X(uint32_t, price) X(uint8_t, rcode)
struct CesUpdateAssetResult {
  CES_DECLARE_FIELDS(CES_UPDATE_ASSET_RESULT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_UPDATE_ASSET_RESULT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_UPDATE_ASSET_RESULT)
};

#define CES_UPDATE_ASSET_META_FIELDS(X)                                        \
  X(Hash, ownerId) X(HashPrefix, serverId)                                     \
  X(uint32_t, reqNonce) X(Hash, assetId) X(HashPrefix, newOwnerId)             \
    X(uint32_t, price)
struct CesUpdateAssetMeta {
  CES_DECLARE_FIELDS(CES_UPDATE_ASSET_META_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_UPDATE_ASSET_META_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_UPDATE_ASSET_META)
};

#define CES_UPDATE_ASSET_META_RESULT_FIELDS(X)                                 \
  X(HashPrefix, ownerId)                                                       \
  X(uint32_t, reqNonce) X(Hash, assetId) X(HashPrefix, newOwnerId)             \
    X(uint32_t, price) X(uint8_t, rcode)
struct CesUpdateAssetMetaResult {
  CES_DECLARE_FIELDS(CES_UPDATE_ASSET_META_RESULT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_UPDATE_ASSET_META_RESULT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_UPDATE_ASSET_META_RESULT)
};

// --- CES_SET_ASSET_OWNER_PAYS (owner toggles the auto-fund bit) ---
#define CES_SET_ASSET_OWNER_PAYS_FIELDS(X)                                     \
  X(Hash, ownerId) X(HashPrefix, serverId)                                     \
  X(uint32_t, reqNonce) X(Hash, assetId) X(uint8_t, ownerPays)
struct CesSetAssetOwnerPays {
  CES_DECLARE_FIELDS(CES_SET_ASSET_OWNER_PAYS_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_SET_ASSET_OWNER_PAYS_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_SET_ASSET_OWNER_PAYS)
};

#define CES_SET_ASSET_OWNER_PAYS_RESULT_FIELDS(X)                              \
  X(HashPrefix, ownerId) X(uint32_t, reqNonce) X(Hash, assetId)               \
    X(uint8_t, rcode)
struct CesSetAssetOwnerPaysResult {
  CES_DECLARE_FIELDS(CES_SET_ASSET_OWNER_PAYS_RESULT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_SET_ASSET_OWNER_PAYS_RESULT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_SET_ASSET_OWNER_PAYS_RESULT)
};

#define CES_UPDATE_ASSET_FAST_FIELDS(X)                                        \
  X(Hash, ownerId) X(HashPrefix, serverId) X(uint32_t, reqNonce) X(Hash, assetId) X(AssetData, content)
struct CesUpdateAssetFast {
  CES_DECLARE_FIELDS(CES_UPDATE_ASSET_FAST_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_UPDATE_ASSET_FAST_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_UPDATE_ASSET_FAST)
};

#define CES_UPDATE_ASSET_FAST_RESULT_FIELDS(X)                                 \
  X(HashPrefix, ownerId)                                                       \
  X(uint32_t, reqNonce) X(Hash, assetId) X(uint8_t, rcode)
struct CesUpdateAssetFastResult {
  CES_DECLARE_FIELDS(CES_UPDATE_ASSET_FAST_RESULT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_UPDATE_ASSET_FAST_RESULT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_UPDATE_ASSET_FAST_RESULT)
};

// --- ASSET FUNDING, BUYING, GIVING ---
#define CES_FUND_ASSET_FIELDS(X)                                               \
  X(Hash, originId) X(HashPrefix, serverId) X(uint32_t, reqNonce) X(Hash, assetId) X(uint16_t, amount)
struct CesFundAsset {
  CES_DECLARE_FIELDS(CES_FUND_ASSET_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_FUND_ASSET_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_FUND_ASSET)
};

#define CES_FUND_ASSET_RESULT_FIELDS(X)                                        \
  X(HashPrefix, originId)                                                      \
  X(uint32_t, reqNonce) X(Hash, assetId) X(uint16_t, amount) X(uint8_t, rcode)
struct CesFundAssetResult {
  CES_DECLARE_FIELDS(CES_FUND_ASSET_RESULT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_FUND_ASSET_RESULT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_FUND_ASSET_RESULT)
};

#define CES_BUY_ASSET_FIELDS(X)                                                \
  X(Hash, originId) X(HashPrefix, serverId)                                    \
  X(uint32_t, reqNonce) X(Hash, assetId) X(uint64_t, priceLimit)
struct CesBuyAsset {
  CES_DECLARE_FIELDS(CES_BUY_ASSET_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_BUY_ASSET_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_BUY_ASSET)
};

#define CES_BUY_ASSET_RESULT_FIELDS(X)                                         \
  X(HashPrefix, originId)                                                      \
  X(uint32_t, reqNonce) X(Hash, assetId) X(uint64_t, priceLimit)               \
    X(uint8_t, rcode)
struct CesBuyAssetResult {
  CES_DECLARE_FIELDS(CES_BUY_ASSET_RESULT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_BUY_ASSET_RESULT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_BUY_ASSET_RESULT)
};

#define CES_GIVE_ASSET_FIELDS(X)                                               \
  X(Hash, ownerId) X(HashPrefix, serverId)                                     \
  X(uint32_t, reqNonce) X(Hash, assetId) X(HashPrefix, newOwnerId)
struct CesGiveAsset {
  CES_DECLARE_FIELDS(CES_GIVE_ASSET_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_GIVE_ASSET_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_GIVE_ASSET)
};

#define CES_GIVE_ASSET_RESULT_FIELDS(X)                                        \
  X(HashPrefix, ownerId)                                                       \
  X(uint32_t, reqNonce) X(Hash, assetId) X(HashPrefix, newOwnerId)             \
    X(uint8_t, rcode)
struct CesGiveAssetResult {
  CES_DECLARE_FIELDS(CES_GIVE_ASSET_RESULT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_GIVE_ASSET_RESULT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_GIVE_ASSET_RESULT)
};

// --- CES_QUERY_ASSET (Custom Validation) ---
#define CES_QUERY_ASSET_FIELDS(X)                                              \
  X(Hash, originId) X(HashPrefix, serverId) X(uint32_t, reqNonce) X(Hash, assetId) X(uint8_t, items)

struct CesQueryAsset {
  CES_DECLARE_FIELDS(CES_QUERY_ASSET_FIELDS)
  Signature sig{};
  static constexpr size_t MAX_ITEMS = 4;
  static constexpr size_t SIZE =
    1 + CES_CALC_SIZE(CES_QUERY_ASSET_FIELDS) + sizeof(Signature);

  size_t getPayloadSize() const {
    return CES_CALC_SIZE(CES_QUERY_ASSET_FIELDS);
  }
  void writePayload(minx::Buffer& buf) {
    if (items >= MAX_ITEMS)
      throw std::runtime_error("too many items");
    CES_WRITE_FIELDS(buf, CES_QUERY_ASSET_FIELDS)
  }
  void readPayload(minx::ConstBuffer& buf) {
    CES_READ_FIELDS(buf, CES_QUERY_ASSET_FIELDS)
    if (items >= MAX_ITEMS)
      throw std::runtime_error("too many items");
  }
  CES_INJECT_SIGNED_METHODS(CES_QUERY_ASSET)
};

// --- ASSET ENTRY & RESULT (Dynamic Size) ---
struct AssetEntry {
  HashPrefix ownerId;
  AssetData content;
  uint16_t balance;
  uint32_t price;
  static constexpr size_t SIZE =
    sizeof(ownerId) + sizeof(content) + sizeof(balance) + sizeof(price);
};

struct CesQueryAssetResult {
  HashPrefix originId;
  uint32_t reqNonce;
  uint8_t items;
  uint8_t rcode;
  std::vector<AssetEntry> assets;
  Signature sig{};

  static constexpr size_t HEADER_SIZE = 1 + sizeof(originId) +
                                        sizeof(reqNonce) + sizeof(items) +
                                        sizeof(rcode) + sizeof(sig);

  size_t getPayloadSize() const {
    size_t sz =
      sizeof(originId) + sizeof(reqNonce) + sizeof(items) + sizeof(rcode);
    if (rcode == CES_OK)
      sz += assets.size() * AssetEntry::SIZE;
    return sz;
  }
  void writePayload(minx::Buffer& buf) {
    if (rcode == CES_OK) {
      if (assets.empty())
        throw std::runtime_error("CES_OK response has no assets");
      items = assets.size() - 1;
    }
    buf.put(originId);
    buf.put(reqNonce);
    buf.put(items);
    buf.put(rcode);
    if (rcode == CES_OK) {
      for (const auto& a : assets) {
        buf.put(a.ownerId);
        buf.put(a.content);
        buf.put(a.balance);
        buf.put(a.price);
      }
    }
  }
  void readPayload(minx::ConstBuffer& buf) {
    originId = buf.get<HashPrefix>();
    reqNonce = buf.get<uint32_t>();
    items = buf.get<uint8_t>();
    rcode = buf.get<uint8_t>();
    assets.clear();
    if (rcode == CES_OK) {
      size_t count = static_cast<size_t>(items) + 1;
      assets.reserve(count);
      for (size_t i = 0; i < count; ++i) {
        AssetEntry a;
        a.ownerId = buf.get<HashPrefix>();
        a.content = buf.get<AssetData>();
        a.balance = buf.get<uint16_t>();
        a.price = buf.get<uint32_t>();
        assets.push_back(a);
      }
    }
  }
  CES_INJECT_SIGNED_METHODS(CES_QUERY_ASSET_RESULT)
};

// --- CES_SET_ALIAS (patch bytes into an alias's value image) ---
// The write is a patch: offset + bytes address the ALIAS_VALUE_BYTES image
// (owner | editor | op | content). aliasId 0 targets the signer's own alias
// (created zeroed on first use; the id is stable across patches, delete to
// drop it); nonzero targets any alias the signer owns or edits. The server
// enforces the patch floors (ALIAS_PATCH_MIN_*) and bounds; an illegal write
// rejects whole.
struct CesSetAlias {
  Hash originId;
  HashPrefix serverId{};
  uint32_t reqNonce;
  uint32_t aliasId;
  uint16_t offset;
  ces::Bytes bytes;   // patch payload; its size is the write length

  size_t getPayloadSize() const {
    return sizeof(originId) + sizeof(serverId) + sizeof(reqNonce) +
           sizeof(aliasId) + sizeof(offset) + sizeof(uint16_t) + bytes.size();
  }

  void writePayload(minx::Buffer& buf) {
    buf.put(originId);
    buf.put(serverId);
    buf.put(reqNonce);
    buf.put(aliasId);
    buf.put(offset);
    buf.put(static_cast<uint16_t>(bytes.size()));
    buf.putBytes(bytes);
  }

  void readPayload(minx::ConstBuffer& buf) {
    originId = buf.get<Hash>();
    serverId = buf.get<HashPrefix>();
    reqNonce = buf.get<uint32_t>();
    aliasId = buf.get<uint32_t>();
    offset = buf.get<uint16_t>();
    uint16_t len = buf.get<uint16_t>();
    if (len > ALIAS_VALUE_BYTES) len = ALIAS_VALUE_BYTES;
    bytes = buf.getBytes<ces::Bytes>(len);
  }

  Signature sig{};
  CES_INJECT_SIGNED_METHODS(CES_SET_ALIAS)
};

#define CES_SET_ALIAS_RESULT_FIELDS(X)                                         \
  X(HashPrefix, originId) X(uint32_t, reqNonce) X(uint32_t, aliasId)           \
    X(uint8_t, rcode)
struct CesSetAliasResult {
  CES_DECLARE_FIELDS(CES_SET_ALIAS_RESULT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_SET_ALIAS_RESULT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_SET_ALIAS_RESULT)
};

// --- CES_DELETE_ALIAS (erase this account's alias) ---
#define CES_DELETE_ALIAS_FIELDS(X)                                             \
  X(Hash, originId) X(HashPrefix, serverId) X(uint32_t, reqNonce)
struct CesDeleteAlias {
  CES_DECLARE_FIELDS(CES_DELETE_ALIAS_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_DELETE_ALIAS_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_DELETE_ALIAS)
};

#define CES_DELETE_ALIAS_RESULT_FIELDS(X)                                      \
  X(HashPrefix, originId) X(uint32_t, reqNonce) X(uint8_t, rcode)
struct CesDeleteAliasResult {
  CES_DECLARE_FIELDS(CES_DELETE_ALIAS_RESULT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_DELETE_ALIAS_RESULT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_DELETE_ALIAS_RESULT)
};

// --- CES_QUERY_ALIAS (unsigned: windowed read of an alias's value image) ---
// offset + length address the ALIAS_VALUE_BYTES image; an out-of-bounds
// window returns found = 0. The whole image is public.
#define CES_QUERY_ALIAS_FIELDS(X)                                              \
  X(uint32_t, aliasId) X(uint16_t, offset) X(uint16_t, length)
struct CesQueryAlias {
  CES_DECLARE_FIELDS(CES_QUERY_ALIAS_FIELDS)
  CES_INJECT_FIXED_UNSIGNED_PAYLOAD(CES_QUERY_ALIAS_FIELDS)
  CES_INJECT_UNSIGNED_METHODS(CES_QUERY_ALIAS)
};

struct CesQueryAliasResult {
  uint32_t aliasId = 0;
  uint16_t offset = 0;
  ces::Bytes bytes;   // the requested window; empty unless found
  uint8_t found = 0;

  size_t getPayloadSize() const {
    return sizeof(aliasId) + sizeof(offset) + sizeof(uint16_t) + bytes.size() +
           sizeof(found);
  }

  void writePayload(minx::Buffer& buf) const {
    buf.put(aliasId);
    buf.put(offset);
    buf.put(static_cast<uint16_t>(bytes.size()));
    buf.putBytes(bytes);
    buf.put(found);
  }

  void readPayload(minx::ConstBuffer& buf) {
    aliasId = buf.get<uint32_t>();
    offset = buf.get<uint16_t>();
    uint16_t len = buf.get<uint16_t>();
    if (len > ALIAS_VALUE_BYTES) len = ALIAS_VALUE_BYTES;
    bytes = buf.getBytes<ces::Bytes>(len);
    found = buf.get<uint8_t>();
  }

  CES_INJECT_UNSIGNED_METHODS(CES_QUERY_ALIAS_RESULT)
};

// --- CES_RUN_ALIAS (execute an alias's inline program) ---
// The alias-id twin of CES_RUN_ASSET: the target must be
// ALIAS_OP_INLINE_PROGRAM; the run gets self = 0 and programOwner = the
// cell's owner. Caller pays gas; allowance caps caller-side spend.
struct CesRunAlias {
  Hash originId;
  HashPrefix serverId{};
  uint32_t reqNonce;
  uint32_t aliasId;
  uint64_t budget;
  uint64_t allowance = std::numeric_limits<uint64_t>::max();
  uint64_t time = 0; // UTC epoch microseconds (required for CES_NONCELESS dedup)
  ces::Bytes input; // up to 1024 bytes
  Signature sig{};

  size_t getPayloadSize() const {
    return sizeof(originId) + sizeof(serverId) + sizeof(reqNonce) +
           sizeof(aliasId) + sizeof(budget) + sizeof(allowance) +
           sizeof(time) + 2 + input.size();
  }

  void writePayload(minx::Buffer& buf) {
    buf.put(originId);
    buf.put(serverId);
    buf.put(reqNonce);
    buf.put(aliasId);
    buf.put(budget);
    buf.put(allowance);
    buf.put(time);
    buf.put(static_cast<uint16_t>(input.size()));
    buf.putBytes(input);
  }

  void readPayload(minx::ConstBuffer& buf) {
    originId = buf.get<Hash>();
    serverId = buf.get<HashPrefix>();
    reqNonce = buf.get<uint32_t>();
    aliasId = buf.get<uint32_t>();
    budget = buf.get<uint64_t>();
    allowance = buf.get<uint64_t>();
    time = buf.get<uint64_t>();
    uint16_t len = buf.get<uint16_t>();
    if (len > 1024) len = 1024;
    input = buf.getBytes<ces::Bytes>(len);
  }
  CES_INJECT_SIGNED_METHODS(CES_RUN_ALIAS)
};

struct CesRunAliasResult {
  HashPrefix originId;
  uint32_t reqNonce;
  uint8_t rcode;
  uint64_t vmError;
  uint64_t budgetUsed;
  uint64_t allowanceUsed;
  ces::Bytes output; // up to 1024 bytes
  Signature sig{};

  size_t getPayloadSize() const {
    return sizeof(originId) + sizeof(reqNonce) + sizeof(rcode) +
           sizeof(vmError) + sizeof(budgetUsed) + sizeof(allowanceUsed) +
           2 + output.size();
  }

  void writePayload(minx::Buffer& buf) {
    buf.put(originId);
    buf.put(reqNonce);
    buf.put(rcode);
    buf.put(vmError);
    buf.put(budgetUsed);
    buf.put(allowanceUsed);
    buf.put(static_cast<uint16_t>(output.size()));
    buf.putBytes(output);
  }

  void readPayload(minx::ConstBuffer& buf) {
    originId = buf.get<HashPrefix>();
    reqNonce = buf.get<uint32_t>();
    rcode = buf.get<uint8_t>();
    vmError = buf.get<uint64_t>();
    budgetUsed = buf.get<uint64_t>();
    allowanceUsed = buf.get<uint64_t>();
    uint16_t len = buf.get<uint16_t>();
    if (len > 1024) len = 1024;
    output = buf.getBytes<ces::Bytes>(len);
  }
  CES_INJECT_SIGNED_METHODS(CES_RUN_ALIAS_RESULT)
};

// --- CES_REGISTER_KEYNAME (bind the signer's key to a name) ---
// The signer IS the entry owner: originId is the 32-byte public key, and the
// signature proves control of it, so no one can bind a name to a key they do
// not hold. `name` is 32 bytes (UTF-8, zero-padded); the server enforces name
// uniqueness (on the spaces->underscore normalized form) and validity.
struct CesRegisterKeyName {
  Hash originId;
  HashPrefix serverId{};
  uint32_t reqNonce = 0;
  ces::Bytes name;   // the name bytes; <= 32

  size_t getPayloadSize() const {
    return sizeof(originId) + sizeof(serverId) + sizeof(reqNonce) +
           sizeof(uint16_t) + name.size();
  }
  void writePayload(minx::Buffer& buf) {
    buf.put(originId);
    buf.put(serverId);
    buf.put(reqNonce);
    buf.put(static_cast<uint16_t>(name.size()));
    buf.putBytes(name);
  }
  void readPayload(minx::ConstBuffer& buf) {
    originId = buf.get<Hash>();
    serverId = buf.get<HashPrefix>();
    reqNonce = buf.get<uint32_t>();
    uint16_t len = buf.get<uint16_t>();
    if (len > 32) len = 32;
    name = buf.getBytes<ces::Bytes>(len);
  }

  Signature sig{};
  CES_INJECT_SIGNED_METHODS(CES_REGISTER_KEYNAME)
};

#define CES_REGISTER_KEYNAME_RESULT_FIELDS(X)                                  \
  X(HashPrefix, originId) X(uint32_t, reqNonce) X(uint8_t, rcode)
struct CesRegisterKeyNameResult {
  CES_DECLARE_FIELDS(CES_REGISTER_KEYNAME_RESULT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_REGISTER_KEYNAME_RESULT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_REGISTER_KEYNAME_RESULT)
};

// --- CES_CLEAR_KEYNAME (erase the signer's own key_name) ---
#define CES_CLEAR_KEYNAME_FIELDS(X)                                            \
  X(Hash, originId) X(HashPrefix, serverId) X(uint32_t, reqNonce)
struct CesClearKeyName {
  CES_DECLARE_FIELDS(CES_CLEAR_KEYNAME_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_CLEAR_KEYNAME_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_CLEAR_KEYNAME)
};

#define CES_CLEAR_KEYNAME_RESULT_FIELDS(X)                                     \
  X(HashPrefix, originId) X(uint32_t, reqNonce) X(uint8_t, rcode)
struct CesClearKeyNameResult {
  CES_DECLARE_FIELDS(CES_CLEAR_KEYNAME_RESULT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_CLEAR_KEYNAME_RESULT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_CLEAR_KEYNAME_RESULT)
};

// --- CES_QUERY_KEYNAME (unsigned: pubkey -> name) ---
#define CES_QUERY_KEYNAME_FIELDS(X) X(Hash, key)
struct CesQueryKeyName {
  CES_DECLARE_FIELDS(CES_QUERY_KEYNAME_FIELDS)
  CES_INJECT_FIXED_UNSIGNED_PAYLOAD(CES_QUERY_KEYNAME_FIELDS)
  CES_INJECT_UNSIGNED_METHODS(CES_QUERY_KEYNAME)
};

struct CesQueryKeyNameResult {
  Hash key{};
  uint8_t found = 0;
  ces::Bytes name;   // the name bytes if found

  size_t getPayloadSize() const {
    return sizeof(key) + sizeof(found) + sizeof(uint16_t) + name.size();
  }
  void writePayload(minx::Buffer& buf) const {
    buf.put(key);
    buf.put(found);
    buf.put(static_cast<uint16_t>(name.size()));
    buf.putBytes(name);
  }
  void readPayload(minx::ConstBuffer& buf) {
    key = buf.get<Hash>();
    found = buf.get<uint8_t>();
    uint16_t len = buf.get<uint16_t>();
    if (len > 32) len = 32;
    name = buf.getBytes<ces::Bytes>(len);
  }
  CES_INJECT_UNSIGNED_METHODS(CES_QUERY_KEYNAME_RESULT)
};

// --- CES_QUERY_KEYNAME_BY_NAME (unsigned: name -> pubkey) ---
struct CesQueryKeyNameByName {
  ces::Bytes name;   // the name to look up (<= 32)

  size_t getPayloadSize() const { return sizeof(uint16_t) + name.size(); }
  void writePayload(minx::Buffer& buf) const {
    buf.put(static_cast<uint16_t>(name.size()));
    buf.putBytes(name);
  }
  void readPayload(minx::ConstBuffer& buf) {
    uint16_t len = buf.get<uint16_t>();
    if (len > 32) len = 32;
    name = buf.getBytes<ces::Bytes>(len);
  }
  CES_INJECT_UNSIGNED_METHODS(CES_QUERY_KEYNAME_BY_NAME)
};

struct CesQueryKeyNameByNameResult {
  ces::Bytes name;   // echo of the queried name: lets the client drop a stale/
                     // reordered reply from a prior lookup (<= 32)
  uint8_t found = 0;
  Hash key{};

  size_t getPayloadSize() const {
    return sizeof(uint16_t) + name.size() + sizeof(found) + sizeof(key);
  }
  void writePayload(minx::Buffer& buf) const {
    buf.put(static_cast<uint16_t>(name.size()));
    buf.putBytes(name);
    buf.put(found);
    buf.put(key);
  }
  void readPayload(minx::ConstBuffer& buf) {
    uint16_t len = buf.get<uint16_t>();
    if (len > 32) len = 32;
    name = buf.getBytes<ces::Bytes>(len);
    found = buf.get<uint8_t>();
    key = buf.get<Hash>();
  }
  CES_INJECT_UNSIGNED_METHODS(CES_QUERY_KEYNAME_BY_NAME_RESULT)
};

// --- CES_SIGNED_QUERY_KEYNAME_BY_NAME (signed, paid: name -> pubkey) ---
// The answer repeats `challenge`, a random number of the client, so a copy of an
// old answer fails.
struct CesSignedQueryKeyNameByName {
  Hash originId{};
  HashPrefix serverId{};
  uint32_t reqNonce = 0;
  uint64_t challenge = 0;
  ces::Bytes name;   // the name to look up (<= 32)
  Signature sig{};

  size_t getPayloadSize() const {
    return sizeof(originId) + sizeof(serverId) + sizeof(reqNonce) +
           sizeof(challenge) + sizeof(uint16_t) + name.size();
  }
  void writePayload(minx::Buffer& buf) {
    buf.put(originId);
    buf.put(serverId);
    buf.put(reqNonce);
    buf.put(challenge);
    buf.put(static_cast<uint16_t>(name.size()));
    buf.putBytes(name);
  }
  void readPayload(minx::ConstBuffer& buf) {
    originId = buf.get<Hash>();
    serverId = buf.get<HashPrefix>();
    reqNonce = buf.get<uint32_t>();
    challenge = buf.get<uint64_t>();
    uint16_t len = buf.get<uint16_t>();
    if (len > 32) len = 32;
    name = buf.getBytes<ces::Bytes>(len);
  }
  CES_INJECT_SIGNED_METHODS(CES_SIGNED_QUERY_KEYNAME_BY_NAME)
};

#define CES_SIGNED_QUERY_KEYNAME_BY_NAME_RESULT_FIELDS(X)                      \
  X(HashPrefix, originId) X(uint32_t, reqNonce) X(uint64_t, challenge)         \
    X(uint8_t, rcode) X(uint8_t, found) X(Hash, key)
struct CesSignedQueryKeyNameByNameResult {
  CES_DECLARE_FIELDS(CES_SIGNED_QUERY_KEYNAME_BY_NAME_RESULT_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_SIGNED_QUERY_KEYNAME_BY_NAME_RESULT_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_SIGNED_QUERY_KEYNAME_BY_NAME_RESULT)
};

// --- UNSIGNED ASSET QUERIES & SERVER INFO ---
#define CES_UNSIGNED_QUERY_ASSET_FIELDS(X) X(Hash, assetId)
struct CesUnsignedQueryAsset {
  CES_DECLARE_FIELDS(CES_UNSIGNED_QUERY_ASSET_FIELDS)
  CES_INJECT_FIXED_UNSIGNED_PAYLOAD(CES_UNSIGNED_QUERY_ASSET_FIELDS)
  CES_INJECT_UNSIGNED_METHODS(CES_UNSIGNED_QUERY_ASSET)
};

#define CES_UNSIGNED_QUERY_ASSET_RESULT_FIELDS(X)                              \
  X(Hash, assetId)                                                             \
  X(HashPrefix, ownerId) X(AssetData, content) X(uint16_t, balance)            \
    X(uint32_t, price)
struct CesUnsignedQueryAssetResult {
  CES_DECLARE_FIELDS(CES_UNSIGNED_QUERY_ASSET_RESULT_FIELDS)
  CES_INJECT_FIXED_UNSIGNED_PAYLOAD(CES_UNSIGNED_QUERY_ASSET_RESULT_FIELDS)
  CES_INJECT_UNSIGNED_METHODS(CES_UNSIGNED_QUERY_ASSET_RESULT)
};

// --- CES_QUERY_PEER_INFO (Unsigned/Public): peer-table slot lookup for discovery ---
#define CES_UNSIGNED_QUERY_PEER_INFO_FIELDS(X) X(uint16_t, index)
struct CesUnsignedQueryPeerInfo {
  CES_DECLARE_FIELDS(CES_UNSIGNED_QUERY_PEER_INFO_FIELDS)
  CES_INJECT_FIXED_UNSIGNED_PAYLOAD(CES_UNSIGNED_QUERY_PEER_INFO_FIELDS)
  CES_INJECT_UNSIGNED_METHODS(CES_QUERY_PEER_INFO)
};

#define CES_UNSIGNED_QUERY_PEER_INFO_RESULT_FIELDS(X)                               \
  X(uint16_t, index) X(uint16_t, peerCount) X(uint8_t, found)                  \
  X(Hash, pubkey) X(PeerAddr, address)
struct CesUnsignedQueryPeerInfoResult {
  CES_DECLARE_FIELDS(CES_UNSIGNED_QUERY_PEER_INFO_RESULT_FIELDS)
  CES_INJECT_FIXED_UNSIGNED_PAYLOAD(CES_UNSIGNED_QUERY_PEER_INFO_RESULT_FIELDS)
  CES_INJECT_UNSIGNED_METHODS(CES_QUERY_PEER_INFO_RESULT)
};

// --- CES_QUERY_SERVER_INFO (Signed, self-describing KV response) ---
#define CES_QUERY_SERVER_INFO_FIELDS(X)                                        \
  X(Hash, originId) X(HashPrefix, serverId) X(uint32_t, reqNonce)

struct CesQueryServerInfo {
  CES_DECLARE_FIELDS(CES_QUERY_SERVER_INFO_FIELDS)
  Signature sig{};
  CES_INJECT_FIXED_SIGNED_PAYLOAD(CES_QUERY_SERVER_INFO_FIELDS)
  CES_INJECT_SIGNED_METHODS(CES_QUERY_SERVER_INFO)
};

// --- CES_QUERY_BUILTIN_INFO (Signed, self-describing KV response) ---
// `name` names one builtin, as in the mount target "builtin:<name>".
struct CesQueryBuiltinInfo {
  Hash originId;
  HashPrefix serverId{};
  uint32_t reqNonce;
  std::string name;
  Signature sig{};

  size_t getPayloadSize() const {
    return sizeof(originId) + sizeof(serverId) + sizeof(reqNonce) + 1 + name.size();
  }

  void writePayload(minx::Buffer& buf) {
    if (name.size() > 255)
      throw std::runtime_error("builtin name too long");
    buf.put(originId);
    buf.put(serverId);
    buf.put(reqNonce);
    buf.put(static_cast<uint8_t>(name.size()));
    buf.putBytes(std::span<const uint8_t>(
      reinterpret_cast<const uint8_t*>(name.data()), name.size()));
  }

  void readPayload(minx::ConstBuffer& buf) {
    originId = buf.get<Hash>();
    serverId = buf.get<HashPrefix>();
    reqNonce = buf.get<uint32_t>();
    uint8_t len = buf.get<uint8_t>();
    name = buf.getBytes<std::string>(len);
  }
  CES_INJECT_SIGNED_METHODS(CES_QUERY_BUILTIN_INFO)
};

struct ServerInfoEntry {
  std::string key;
  std::string value;
};

// The most bytes of a server-info or builtin-info reply (opcode, payload and
// signature), so that it fits one datagram that is never fragmented: the UDP
// payload of the minimum IPv6 MTU (1232) minus the MINX message header (type,
// version and the two passwords, 18 bytes).
inline constexpr size_t kMaxInfoReplyBytes = 1232 - 18;

// A signed result that carries key-value entries. The server-info and the
// builtin-info replies have this shape.
template <uint8_t OpCode>
struct CesKvInfoResult {
  HashPrefix originId;
  uint32_t reqNonce;
  uint8_t rcode;
  std::vector<ServerInfoEntry> entries;
  Signature sig{};

  size_t getPayloadSize() const {
    size_t sz = sizeof(originId) + sizeof(reqNonce) + sizeof(rcode);
    if (rcode == CES_OK) {
      // Convert to map for logkv serialization
      std::map<std::string, std::string> m;
      for (auto& e : entries) m[e.key] = e.value;
      sz += logkv::serializer<std::map<std::string, std::string>>::get_size(m);
    }
    return sz;
  }

  void writePayload(minx::Buffer& buf) {
    buf.put(originId);
    buf.put(reqNonce);
    buf.put(rcode);
    if (rcode == CES_OK) {
      std::map<std::string, std::string> m;
      for (auto& e : entries) m[e.key] = e.value;
      size_t sz = logkv::serializer<std::map<std::string, std::string>>::get_size(m);
      std::vector<char> tmp(sz);
      logkv::serializer<std::map<std::string, std::string>>::write(
        tmp.data(), sz, m);
      buf.putBytes(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(tmp.data()), tmp.size()));
    }
  }

  void readPayload(minx::ConstBuffer& buf) {
    originId = buf.get<HashPrefix>();
    reqNonce = buf.get<uint32_t>();
    rcode = buf.get<uint8_t>();
    entries.clear();
    if (rcode == CES_OK) {
      size_t avail = buf.getRemainingBytesCount();
      if (avail < sizeof(Signature))
        throw std::runtime_error("truncated info result");
      auto mapData = buf.getBytes<std::vector<char>>(avail - sizeof(Signature));
      std::map<std::string, std::string> m;
      logkv::serializer<std::map<std::string, std::string>>::read(
        mapData.data(), mapData.size(), m);
      for (auto& [k, v] : m)
        entries.push_back({k, v});
    }
  }
  CES_INJECT_SIGNED_METHODS(OpCode)
};

using CesQueryServerInfoResult = CesKvInfoResult<CES_QUERY_SERVER_INFO_RESULT>;
using CesQueryBuiltinInfoResult = CesKvInfoResult<CES_QUERY_BUILTIN_INFO_RESULT>;

} // namespace ces