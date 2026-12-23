#pragma once

#include <minx/minx.h>
#include <minx/proxy/minxclienttransport.h>

#include <ces/account.h>
#include <ces/asset.h>
#include <ces/util/ctrlc.h>
#include <ces/keys.h>
#include <ces/protocol.h>
#include <ces/types.h>

#include <atomic>
#include <functional>
#include <limits>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace ces {

class CesClient : public minx::MinxListener {
public:
  /** The Minx config of a client: a recv ring of CLIENT_RECV_BUFFERS and a
   *  spam filter CLIENT_SPAM_FILTER_WIDTH wide. The Minx defaults are sized
   *  for a server: a ring for an inbound backlog (DEFAULT_RECV_BUFFERS_SIZE,
   *  ~32MB) and a filter for many addresses (DEFAULT_SPAM_FILTER_WIDTH,
   *  ~12MB), both written up front. A client has one or two requests in
   *  flight, to a few servers. */
  static constexpr size_t CLIENT_RECV_BUFFERS = 256;
  static constexpr size_t CLIENT_SPAM_FILTER_WIDTH = 1024;
  static minx::MinxConfig clientConfig(const std::string& name = "cl");

  /** Construct in UDP mode (direct connection to server). A caller that
   *  receives bursts of datagrams can pass a config with a larger ring. */
  CesClient(const boost::asio::ip::udp::endpoint& serverEndpoint,
            bool useDataset = true,
            const minx::MinxConfig& config = clientConfig());

  /** Construct in TCP proxy mode (connection through a MinxProxy). */
  CesClient(const boost::asio::ip::tcp::endpoint& proxyEndpoint,
            bool useDataset = true);

  virtual ~CesClient();

  void setKey(const KeyPair& keyPair);
  void setTries(int tries) { tries_ = tries > 0 ? tries : 1; }
  int getTries() const { return tries_; }
  // Per-attempt reply timeout, which doubles as the sleep between connect
  // retries (ms). Default 3000; a fast-fail caller (e.g. a crawler that must
  // not block 3s on a dead host) lowers it. Clamped to >= 1.
  void setRetryIntervalMs(int ms) { retryIntervalMs_ = ms > 0 ? ms : 1; }
  int getRetryIntervalMs() const { return retryIntervalMs_; }
  // Another thread ends the wait of the running call, and of each later one.
  void cancel() { answered_.cancel(); }
  bool start(uint16_t localPort = 0);
  bool stop();
  bool connect();
  bool disconnect();

  // Move this (started) client to a different remote, reusing the transport.
  // The udp overload moves to a new server; the tcp overload reconnects to a
  // new proxy. Both disconnect() to drop per-peer session state; the udp
  // overload also moves the inbound fence (currentTarget_). Returns false in
  // the wrong mode or, for tcp, on reconnect failure. Call connect() after.
  bool setRemoteEndpoint(const boost::asio::ip::udp::endpoint& serverEndpoint);
  bool setRemoteEndpoint(const boost::asio::ip::tcp::endpoint& proxyEndpoint);
  bool getInfo();

  int proveWork(const minx::MinxProveWork& msg, minx::Hash& beneficiary,
                uint64_t& creditAmount, uint64_t& time);

  /**
   * Query the state of a given account (unsigned, free). A key with no account
   * gives CES_OK, and all values are zero.
   * @return CES_OK or CES_ERROR_TIMEOUT/INTERNAL
   */
  uint8_t queryAccount(const ces::HashPrefix& accountMapKey, int64_t& balance,
                       uint32_t& nonce,
                       ces::HashPrefix& lastXferDest,
                       uint64_t& lastXferAmount,
                       uint32_t& lastXferTime);
  uint8_t queryAccount(const ces::HashPrefix& accountMapKey, int64_t& balance,
                       uint32_t& nonce);

  /**
   * Signed query for account details: the account, and up to `items` accounts that
   * follow it in the table. A longer page than CesQueryAccountResult::MAX_ACCOUNTS
   * (18) does not fit the reply, so it has only that many.
   * @return CES_OK, protocol error, or CES_ERROR_TIMEOUT/INTERNAL
   */
  uint8_t queryAccountSigned(const ces::HashPrefix& accountMapKey,
                             uint8_t items,
                             std::vector<AccountEntry>& accounts);

  /**
   * Safe transfer — fails if destination account doesn't exist.
   * @return CES_OK on success, CES_ERROR_TARGET_NOT_FOUND, or other error.
   */
  uint8_t transfer(const ces::Hash& dest, uint64_t amount,
                   int64_t& newOriginBal);

  /**
   * Open transfer — auto-creates destination account if it doesn't exist.
   * @return CES_OK on success, otherwise specific error code.
   */
  uint8_t openTransfer(const ces::Hash& dest, uint64_t amount,
                       int64_t& newOriginBal);

  /**
   * Create payment account — creates dest with negative balance (amount owed).
   * It costs the fees only: the payer brings the amount.
   * Fails if destination already exists.
   * @return CES_OK on success, CES_ERROR_INVALID_TARGET_ACCOUNT if exists.
   */
  uint8_t createPayment(const ces::Hash& dest, uint64_t amount,
                        uint8_t days, int64_t& newOriginBal);

  /**
   * Cross-server transfer — send credits to a key on a peer server.
   * The local server handles the settlement.
   * @return CES_OK, CES_ERROR_UNKNOWN_PEER, CES_ERROR_QUEUE_FULL,
   *         or standard error.
   */
  uint8_t crossTransfer(const ces::Hash& dest, uint64_t amount,
                        const std::string& destServer,
                        int64_t& newOriginBal);

  // successfulCount sentinel for "outcome unknown" (request sent, no reply).
  // Distinct from 0 (= none applied). Real counts are 0..MAX_ITEMS.
  static constexpr uint8_t BULK_COUNT_UNKNOWN = 0xFF;

  // The server makes the transfers in order, and stops at the first one that
  // fails. The ones before it stay. successfulCount is how many it made, also
  // when the result is an error, so look at it before you send the rest. With
  // CES_OK it is all of them, and with CES_ERROR_TIMEOUT or a Ctrl+C it is
  // BULK_COUNT_UNKNOWN.
  uint8_t bulkTransfer(const std::vector<BulkTransferItem>& transfers,
                       int64_t& newOriginBal, uint8_t& successfulCount);

  // Make the RandomX engine for the key of the server ready, as mine() does
  // first. The full dataset takes a minute or more on a slow computer. False when
  // the server does not answer, at Ctrl+C, or when `goOn` gives false. Over UDP the
  // engine starts in its own thread and goes on, so a later call waits less.
  bool preparePoWEngine(const std::function<bool()>& goOn = {});

  /**
   * Mine a PoW solution.
   * @param extraDifficulty Added to server's minDiff.
   * @param appData Optional application data (map<string,string>).
   *   Serialized into the PoW data field; hdata = SHA256 of that payload.
   *   An empty map hashes the empty payload (a fixed, non-zero digest).
   */
  std::optional<minx::MinxProveWork> mine(
    const uint8_t extraDifficulty,
    const std::map<std::string, std::string>& appData = {},
    int numThreads = 1,
    uint64_t startNonce = 0,
    uint64_t maxIters = 0);

  // --- Asset Operations (Return uint8_t status code) ---

  uint8_t createAsset(const Hash& assetId, const AssetData& content,
                      uint16_t days, bool private_ = false,
                      bool immutable = false, bool ownerPays = false);
  // Atomically create `count` account-owned cells at firstKey||0..count-1
  // (firstKey is prefix||0). Success means all cells exist.
  uint8_t createAssetRange(const Hash& firstKey, uint32_t count, uint16_t days);
  uint8_t setAssetOwnerPays(const Hash& assetId, bool ownerPays);

  uint8_t updateAsset(const Hash& assetId, const HashPrefix& newOwner,
                      const AssetData& content, uint32_t price);

  uint8_t updateAssetMeta(const Hash& assetId, const HashPrefix& newOwner,
                          uint32_t price);

  uint8_t updateAssetFast(const Hash& assetId, const AssetData& content);

  uint8_t fundAsset(const Hash& assetId, uint16_t days);

  uint8_t buyAsset(const Hash& assetId, uint64_t amount);

  uint8_t giveAsset(const Hash& assetId, const HashPrefix& newOwner);

  /**
   * Execute VM bytecode on an asset.
   * @param allowance Per-run cap on caller-account debits inside the VM
   *   (transfers, asset purchases, protocol fees). UINT64_MAX = no
   *   enforcement. Use a smaller value when running an untrusted gateway
   *   program that should not be able to drain more than a budgeted amount
   *   from the caller's account beyond the gas budget itself.
   * @return CES_OK on VM success, CES_ERROR_VM_FAILED on VM error, or protocol error.
   * On success, outVmError=CESVM_OK. On VM failure, outVmError has the VM error code.
   */
  uint8_t runAsset(const Hash& assetId, uint64_t budget,
                   const ces::Bytes& input,
                   uint64_t& outVmError, uint64_t& outBudgetUsed,
                   ces::Bytes& outOutput,
                   bool nonceless = false,
                   uint64_t allowance =
                     std::numeric_limits<uint64_t>::max());

  // Allowance consumed by the most recent runAsset() reply. Always
  // 0 when the call used the unlimited-allowance sentinel, or when
  // the run failed.
  uint64_t getLastRunAssetAllowanceUsed() const {
    return runAssetResultAllowanceUsed_;
  }

  // Execute an alias's inline program (ALIAS_OP_INLINE_PROGRAM cell). Same
  // contract as runAsset with an alias-id target: caller pays gas, allowance
  // caps caller-side spend; the run acts as the cell's owner for alias
  // writes and the allowance-exempt syscalls.
  uint8_t runAlias(uint32_t aliasId, uint64_t budget,
                   const ces::Bytes& input,
                   uint64_t& outVmError, uint64_t& outBudgetUsed,
                   ces::Bytes& outOutput,
                   bool nonceless = false,
                   uint64_t allowance =
                     std::numeric_limits<uint64_t>::max());

  // Alias id linked to the account in the most recent queryAccount() reply
  // (0 = none).
  uint32_t getLastQueryAccountAliasId() const { return accQueryAliasId_; }
  // The rest of the key of that account (zeros = no account). The question has only the
  // first 8 bytes, and an account with these bytes can have another key.
  const HashTail& getLastQueryAccountKeyTail() const { return accQueryKeyTail_; }

  // Originate a gossip from this client. The home server floods the message
  // across the peer mesh and charges this client's account the first-hop relay
  // fee (a burn -- a client has no ledger to receive the conserved leg). dest
  // all-zero = broadcast, otherwise a targeted route. Returns the home server's
  // rcode (CES_OK = accepted and injected).
  uint8_t gossip(const ces::Bytes& msg, uint64_t budget, const Hash& dest);

  /**
   * Query an asset, and up to `items` that follow it in the table (3 at most). A
   * zero id starts at the first one. Private assets of others are left out.
   * @return CES_OK, CES_ERROR_ASSET_NOT_FOUND, etc.
   */
  uint8_t queryAssetSigned(const Hash& assetId, uint8_t items,
                           std::vector<AssetEntry>& assets);

  /**
   * Query asset (Unsigned/Public).
   * @param outBalance raw 16-bit balance: bits 0..11 = days remaining (max
   *   4095); bit 12 = owner-pays; bit 13 = immutable; bit 14 = asset-owned;
   *   bit 15 = private. Use `assetDays(b)` for the day count and the
   *   `isAsset{Private,Owned,Immutable,OwnerPays}(b)` predicates for flags.
   * @return CES_OK or CES_ERROR_TIMEOUT. For an asset that does not exist, the
   *   result is CES_OK with a zero owner, zero content and 0 days.
   */
  uint8_t queryAsset(const Hash& assetId, HashPrefix& outOwner,
                     AssetData& outContent, uint16_t& outBalance,
                     uint32_t& outPrice);

  // --- Alias Operations ---
  // writeAlias patches bytes into an alias's value image at offset (aliasId 0
  // = my own alias, created on first use). readAlias is the unsigned windowed
  // read of the image; outFound is false for an unknown id or an
  // out-of-bounds window.
  uint8_t writeAlias(uint32_t aliasId, uint16_t offset, const ces::Bytes& bytes,
                     uint32_t& outAliasId);
  uint8_t deleteAlias();
  uint8_t readAlias(uint32_t aliasId, uint16_t offset, uint16_t length,
                    ces::Bytes& outBytes, bool& outFound);

  // key_names: bind THIS client's key to `name` (the signer is the owner);
  // clear it; and unsigned lookups both ways. `name` is <= 32 bytes.
  uint8_t registerKeyName(const ces::Bytes& name);
  uint8_t clearKeyName();
  uint8_t queryKeyName(const Hash& key, ces::Bytes& outName, bool& outFound);
  uint8_t queryKeyNameByName(const ces::Bytes& name, Hash& outKey,
                             bool& outFound);
  // The same question for one query fee, with an answer that the server signs.
  // A payment to a name must use it: somebody on the network path can change the
  // free answer.
  uint8_t queryKeyNameByNameSigned(const ces::Bytes& name, Hash& outKey,
                                   bool& outFound);

  /**
   * Query a peer-table slot (Unsigned/Public) for discovery.
   * @return CES_OK (outFound says whether the slot held a peer) or
   *   CES_ERROR_TIMEOUT.
   */
  uint8_t queryPeerInfo(uint16_t index, uint16_t& outCount, bool& outFound,
                    Hash& outPubkey, std::string& outAddress);


  /**
   * Query extended server info (Signed/Paid).
   * Returns self-describing key-value pairs.
   * @return CES_OK, protocol error, or CES_ERROR_TIMEOUT/INTERNAL
   */
  uint8_t queryServerInfo(std::vector<ServerInfoEntry>& outEntries);
  // Paid KV info of one builtin that the server mounts, by its name (the
  // part after "builtin:" in a mount target, such as "file").
  uint8_t queryBuiltinInfo(const std::string& name,
                           std::vector<ServerInfoEntry>& outEntries);

  // Info obtained from the MINX handshake (available after connect)
  uint8_t getMinDifficulty() const { return serverMinDiff_; }
  // The MINUTES until the server takes proofs of work (0 = now, 255 = or more).
  uint8_t getMinSecsPoW() const { return serverMinSecsPoW_; }
  // For how many more minutes the server drops each proof of work (its pow_delay,
  // after a start). 0 = it takes them, 255 = 255 or more. Through a TCP proxy it is
  // always 0, because the proxy answers with a copy of an old INFO.
  unsigned minutesUntilPoW() const {
    return transport_->isTcp() ? 0u : serverMinSecsPoW_;
  }
  uint16_t getPendingPoWs() const { return serverPendingPoWs_; }
  uint16_t getTps() const { return serverTps_; }
  uint16_t getServerRpcPort() const { return serverRpcPort_; }
  // Server PoW engine presence: 1 = present, 0 = absent (mining submissions
  // are dropped), -1 = unknown (server predates the INFO flags byte).
  int8_t getServerPowEngine() const { return serverPowEngine_; }
  // The server refuses a nonceless request with the time of now: it restarted some
  // minutes ago, or its clock and ours are too far apart. A settlement that is sent to
  // it now is lost.
  bool getServerRefusesNonceless() const { return serverRefusesNonceless_; }
  const minx::Hash& getServerKey() const { return serverKey_; }
  HashPrefix getServerId() const { return Account::getMapKey(serverKey_); }
  // The account of the key that signs.
  HashPrefix getMyId() const {
    return Account::getMapKey(keyPair_.getPublicKeyAsHash());
  }

  void incomingInfo(const minx::SockAddr& addr,
                    const minx::MinxInfo& msg) override;
  void incomingMessage(const minx::SockAddr& addr,
                       const minx::MinxMessage& msg) override;
  void incomingApplication(const minx::SockAddr& addr,
                           const uint8_t code,
                           const minx::Bytes& data) override;

  // Set a callback for incoming APPLICATION messages (server push).
  // Called on the network thread — keep it fast.
  using ApplicationCallback = std::function<void(const uint8_t* data, size_t len)>;
  void onApplicationMessage(ApplicationCallback cb) { appCallback_ = std::move(cb); }
  bool ensureServerTicket();

private:
  // The next nonce of our account, for a signed operation. The server signs its
  // answer: with an old nonce, the signed answer to an old request would fit too.
  // When no answer comes, an operation returns CES_ERROR_UNREACHABLE: it sent
  // nothing but this question.
  uint8_t getMyNonce(uint32_t& outNextNonce);

  // True iff `addr` is the server currently pointed at; always true in TCP
  // proxy mode. The incoming* handlers call it to drop a reply from a previous
  // server, which the re-pointable open socket can still deliver.
  bool isCurrentPeer(const minx::SockAddr& addr) const;

  // Send a signed request and wait for a matching response, with retries.
  // The caller is responsible for filling `req` completely (including
  // originId/ownerId, serverId, reqNonce, and op-specific fields) before
  // calling. `gen` is the generation counter that the incoming dispatcher
  // increments when the matching response arrives. `resultCode` is the
  // member where the dispatcher stores the response's rcode. `matchFn`
  // returns true when a newly-arrived response matches this request's
  // identity fields (typically checking reqNonce and originId/ownerId).
  //
  // Returns `resultCode` on success, CES_ERROR_INTERNAL on interrupt or
  // handshake failure, CES_ERROR_TIMEOUT when the outcome is not known: no
  // answer to any copy, or a later copy whose number is used up. Then an
  // earlier copy worked or was refused, and its answer is lost.
  template <typename Req, typename MatchFn>
  uint8_t sendSigned(Req& req, std::atomic<uint64_t>& gen,
                     const uint8_t& resultCode, MatchFn&& matchFn) {
    if (!ensureServerTicket())
      return CES_ERROR_INTERNAL;
    int sent = 0;
    switch (ask(req.toBytes(keyPair_), gen, sent, matchFn)) {
    case ces::WaitResult::Success: {
      const uint8_t rc = resultCode;
      if (sent > 1 && rc == CES_ERROR_WRONG_NONCE) return CES_ERROR_TIMEOUT;
      return rc;
    }
    case ces::WaitResult::Interrupted:
      return CES_ERROR_INTERNAL;
    case ces::WaitResult::Timeout:
      break;
    }
    return CES_ERROR_TIMEOUT;
  }

  // Send a request, and a copy at each timeout, until matchFn takes an answer. The
  // caller has a ticket. `sent` gets the number of copies.
  template <typename MatchFn>
  ces::WaitResult ask(minx::Bytes data, std::atomic<uint64_t>& gen, int& sent,
                      MatchFn&& matchFn) {
    const minx::MinxMessage msg{0, transport_->generatePassword(), serverTicket_,
                                std::move(data)};
    const uint64_t g = gen.load();
    for (sent = 1; sent <= tries_; ++sent) {
      transport_->sendMessage(msg);
      const auto res = answered_.waitFor(retryIntervalMs_, [&]() {
        return g < gen.load() && matchFn();
      });
      if (res != ces::WaitResult::Timeout) return res;
    }
    return ces::WaitResult::Timeout;
  }

  std::unique_ptr<minx::MinxClientTransport> transport_;
  KeyPair keyPair_;

  // The server currently pointed at, normalized to v4-mapped IPv6 to match
  // inbound sender addresses on the dual-stack v6 socket. Written by the ctor
  // and setRemoteEndpoint on the caller thread, read by the incoming* handlers
  // on the IO thread; the mutex guards that.
  minx::SockAddr currentTarget_;
  mutable std::mutex targetMutex_;
  int tries_ = 3;
  int retryIntervalMs_ = 3000;
  ces::WaitPoint answered_;   // a caller waits here for its answer
  ApplicationCallback appCallback_;
  std::atomic<bool> connected_ = false;   // also read on the IO thread
  minx::Hash serverKey_;
  uint8_t serverMinDiff_ = 0;
  uint64_t serverMinPoWTimestamp_ = 0;
  uint64_t serverTicket_ = 0;
  uint64_t serverTicketLastTime_ = 0;
  uint8_t serverMinSecsPoW_ = 0;
  uint16_t serverPendingPoWs_ = 0;
  uint16_t serverTps_ = 0;
  uint16_t serverRpcPort_ = 0;
  int8_t serverPowEngine_ = -1;
  bool serverRefusesNonceless_ = false;
  std::atomic<uint64_t> serverInfoGen_ = 0;

  // Tracking vars
  HashPrefix accQueryId_;
  int64_t accQueryBal_ = 0;
  uint32_t accQueryNonce_ = 0;
  HashPrefix accQueryLastXferDest_{};
  uint64_t accQueryLastXferAmount_ = 0;
  uint32_t accQueryLastXferTime_ = 0;
  uint32_t accQueryAliasId_ = 0;
  HashTail accQueryKeyTail_{};
  std::atomic<uint64_t> accQueryGen_ = 0;

  std::mutex nonceMutex_;   // the caller reads one whole answer
  CesQueryNonceResult nonceResult_;
  std::atomic<uint64_t> nonceGen_ = 0;

  minx::Hash solQueryHash_;
  uint8_t solQueryCode_ = 0;
  std::atomic<uint64_t> solQueryGen_ = 0;

  minx::Hash proveWorkSolHash_;
  minx::Hash proveWorkBeneficiary_;
  uint64_t proveWorkCreditAmount_ = 0;
  uint64_t proveWorkServerTimeSecsEpoch_ = 0;
  std::atomic<uint64_t> proveWorkGen_ = 0;

  HashPrefix transferResultOriginId_{};
  uint8_t transferResultCode_ = 0;
  uint32_t transferResultNonce_ = 0;
  int64_t transferNewOriginBal_ = 0;
  std::atomic<uint64_t> transferGen_ = 0;

  HashPrefix openTransferResultOriginId_{};
  uint8_t openTransferResultCode_ = 0;
  uint32_t openTransferResultNonce_ = 0;
  int64_t openTransferNewOriginBal_ = 0;
  std::atomic<uint64_t> openTransferGen_ = 0;

  HashPrefix createPaymentResultOriginId_{};
  uint8_t createPaymentResultCode_ = 0;
  uint32_t createPaymentResultNonce_ = 0;
  int64_t createPaymentNewOriginBal_ = 0;
  std::atomic<uint64_t> createPaymentGen_ = 0;

  HashPrefix crossTransferResultOriginId_{};
  uint8_t crossTransferResultCode_ = 0;
  uint32_t crossTransferResultNonce_ = 0;
  int64_t crossTransferNewOriginBal_ = 0;
  std::atomic<uint64_t> crossTransferGen_ = 0;

  HashPrefix bulkTransferResultOriginId_{};
  uint8_t bulkTransferResultCode_ = 0;
  uint8_t bulkTransferSuccessfulCount_ = 0;
  uint32_t bulkTransferResultNonce_ = 0;
  int64_t bulkTransferNewOriginBal_ = 0;
  std::atomic<uint64_t> bulkTransferGen_{0};

  HashPrefix accSignedQueryOriginId_;
  uint32_t accSignedQueryReqNonce_ = 0;
  std::vector<AccountEntry> accSignedQueryAccounts_;
  uint8_t accSignedQueryResultCode_ = 0;
  std::atomic<uint64_t> accSignedQueryGen_ = 0;

  // Alias Results
  HashPrefix setAliasResultOriginId_{};
  uint32_t setAliasResultNonce_ = 0;
  uint32_t setAliasResultId_ = 0;
  uint8_t setAliasResultCode_ = 0;
  std::atomic<uint64_t> setAliasGen_ = 0;

  HashPrefix deleteAliasResultOriginId_{};
  uint32_t deleteAliasResultNonce_ = 0;
  uint8_t deleteAliasResultCode_ = 0;
  std::atomic<uint64_t> deleteAliasGen_ = 0;

  uint32_t queryAliasResultId_ = 0;
  uint16_t queryAliasResultOffset_ = 0;
  ces::Bytes queryAliasResultBytes_;
  uint8_t queryAliasResultFound_ = 0;
  std::atomic<uint64_t> queryAliasGen_ = 0;

  // key_name results
  HashPrefix registerKeyNameResultOriginId_{};
  uint32_t registerKeyNameResultNonce_ = 0;
  uint8_t registerKeyNameResultCode_ = 0;
  std::atomic<uint64_t> registerKeyNameGen_ = 0;
  HashPrefix clearKeyNameResultOriginId_{};
  uint32_t clearKeyNameResultNonce_ = 0;
  uint8_t clearKeyNameResultCode_ = 0;
  std::atomic<uint64_t> clearKeyNameGen_ = 0;
  Hash queryKeyNameResultKey_{};
  ces::Bytes queryKeyNameResultName_;
  uint8_t queryKeyNameResultFound_ = 0;
  std::atomic<uint64_t> queryKeyNameGen_ = 0;
  ces::Bytes qknByNameResultName_;  // echoed query name (stale-reply guard)
  uint8_t qknByNameResultFound_ = 0;
  Hash qknByNameResultKey_{};
  std::atomic<uint64_t> qknByNameGen_ = 0;
  std::mutex qknSignedMutex_;   // the caller reads one whole answer
  CesSignedQueryKeyNameByNameResult qknSignedResult_;
  std::atomic<uint64_t> qknSignedGen_ = 0;

  // Asset Results
  HashPrefix createAssetResultOriginId_;
  uint32_t createAssetResultNonce_ = 0;
  uint8_t createAssetResultCode_ = 0;
  std::atomic<uint64_t> createAssetGen_ = 0;

  HashPrefix createAssetRangeResultOriginId_;
  uint32_t createAssetRangeResultNonce_ = 0;
  uint8_t createAssetRangeResultCode_ = 0;
  std::atomic<uint64_t> createAssetRangeGen_ = 0;

  HashPrefix updateAssetResultOwnerId_;
  uint32_t updateAssetResultNonce_ = 0;
  uint8_t updateAssetResultCode_ = 0;
  std::atomic<uint64_t> updateAssetGen_ = 0;

  HashPrefix updateAssetFastResultOwnerId_;
  uint32_t updateAssetFastResultNonce_ = 0;
  uint8_t updateAssetFastResultCode_ = 0;
  std::atomic<uint64_t> updateAssetFastGen_ = 0;

  HashPrefix updateAssetMetaResultOwnerId_;
  uint32_t updateAssetMetaResultNonce_ = 0;
  uint8_t updateAssetMetaResultCode_ = 0;
  std::atomic<uint64_t> updateAssetMetaGen_ = 0;

  HashPrefix setAssetOwnerPaysResultOwnerId_;
  uint32_t setAssetOwnerPaysResultNonce_ = 0;
  uint8_t setAssetOwnerPaysResultCode_ = 0;
  std::atomic<uint64_t> setAssetOwnerPaysGen_ = 0;

  HashPrefix fundAssetResultOriginId_;
  uint32_t fundAssetResultNonce_ = 0;
  uint8_t fundAssetResultCode_ = 0;
  std::atomic<uint64_t> fundAssetGen_ = 0;

  HashPrefix buyAssetResultOriginId_;
  uint32_t buyAssetResultNonce_ = 0;
  uint8_t buyAssetResultCode_ = 0;
  std::atomic<uint64_t> buyAssetGen_ = 0;

  HashPrefix giveAssetResultOwnerId_;
  uint32_t giveAssetResultNonce_ = 0;
  uint8_t giveAssetResultCode_ = 0;
  std::atomic<uint64_t> giveAssetGen_ = 0;

  HashPrefix runAssetResultOriginId_;
  uint32_t runAssetResultNonce_ = 0;
  uint8_t runAssetResultCode_ = 0;
  uint64_t runAssetResultVmError_ = 0;
  uint64_t runAssetResultBudgetUsed_ = 0;
  uint64_t runAssetResultAllowanceUsed_ = 0;
  ces::Bytes runAssetResultOutput_;

  HashPrefix runAliasResultOriginId_;
  uint32_t runAliasResultNonce_ = 0;
  uint8_t runAliasResultCode_ = 0;
  uint64_t runAliasResultVmError_ = 0;
  uint64_t runAliasResultBudgetUsed_ = 0;
  uint64_t runAliasResultAllowanceUsed_ = 0;
  ces::Bytes runAliasResultOutput_;
  std::atomic<uint64_t> runAliasGen_ = 0;

  HashPrefix gossipResultOriginId_;
  uint8_t gossipResultCode_ = 0;
  std::atomic<uint64_t> gossipGen_ = 0;
  std::atomic<uint64_t> runAssetGen_ = 0;

  HashPrefix assetQueryOriginId_{};
  uint32_t assetQueryReqNonce_ = 0;
  uint8_t assetQueryResultCode_ = 0;
  std::vector<AssetEntry> assetQueryAssets_;
  std::atomic<uint64_t> assetQueryGen_ = 0;

  Hash assetUnsignedQueryId_;
  HashPrefix assetUnsignedQueryOwner_;
  AssetData assetUnsignedQueryContent_;
  uint16_t assetUnsignedQueryBalance_ = 0;
  uint32_t assetUnsignedQueryPrice_ = 0;
  uint8_t assetUnsignedQueryResultCode_ = 0;
  std::atomic<uint64_t> assetUnsignedQueryGen_ = 0;

  uint16_t peerQueryIndex_ = 0;
  uint16_t peerQueryCount_ = 0;
  uint8_t peerQueryFound_ = 0;
  Hash peerQueryPubkey_{};
  PeerAddr peerQueryAddress_{};
  std::atomic<uint64_t> peerQueryGen_ = 0;


  HashPrefix serverInfoExtOriginId_;
  uint32_t serverInfoExtReqNonce_ = 0;
  uint8_t serverInfoExtResultCode_ = 0;
  std::vector<ServerInfoEntry> serverInfoExtEntries_;
  std::atomic<uint64_t> serverInfoExtGen_ = 0;

  HashPrefix builtinInfoOriginId_;
  uint32_t builtinInfoReqNonce_ = 0;
  uint8_t builtinInfoResultCode_ = 0;
  std::vector<ServerInfoEntry> builtinInfoEntries_;
  std::atomic<uint64_t> builtinInfoGen_ = 0;
};

} // namespace ces