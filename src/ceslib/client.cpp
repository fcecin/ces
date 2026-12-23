#include <ces/client.h>
#include <ces/keyname.h>

#include <minx/blog.h>
LOG_MODULE("ccl");

#include <minx/minx.h>

#include <ces/util/ctrlc.h>
#include <ces/protocol.h>

#include <cryptopp/sha.h>
#include <logkv/autoser.h>
#include <logkv/autoser/bytes.h>
#include <logkv/autoser/associative.h>

#include <algorithm>
#include <limits>
#include <thread>

namespace ces {

// Plain unit conversion, used when the server reports its minimum-time-before-
// accepting-PoW in minutes and we need an absolute UTC-seconds deadline.
static constexpr uint64_t SECS_PER_MIN = 60;

// Polling interval while waiting for the RandomX VM/dataset to finish
// initializing before `mine()` can call `proveWork()`.
static constexpr int POW_INIT_POLL_MS = 100;

// The most bytes in the input of a run and in the message of a gossip. The server
// drops a longer request with no answer (readPayload in protocol.h).
static constexpr size_t MAX_INPUT_BYTES = 1024;

// Normalize to v4-mapped IPv6, the form inbound sender addresses take on the
// dual-stack v6 socket, so the fence can compare addresses directly.
static minx::SockAddr normalizeV6(const boost::asio::ip::udp::endpoint& ep) {
  auto a = ep.address();
  if (a.is_v4())
    a = boost::asio::ip::make_address_v6(boost::asio::ip::v4_mapped, a.to_v4());
  return minx::SockAddr(a, ep.port());
}

CesClient::CesClient(const boost::asio::ip::udp::endpoint& serverEndpoint,
                      bool useDataset, const minx::MinxConfig& config)
  : currentTarget_(normalizeV6(serverEndpoint)) {
  LOGTRACE << "CesClient (UDP)";
  transport_ =
    std::make_unique<minx::MinxClientTransport>(this, serverEndpoint, config);
  transport_->setUseDataset(useDataset);
}

CesClient::CesClient(const boost::asio::ip::tcp::endpoint& proxyEndpoint,
                      bool useDataset) {
  LOGTRACE << "CesClient (TCP)";
  transport_ = std::make_unique<minx::MinxClientTransport>(this, proxyEndpoint);
  transport_->setUseDataset(useDataset);
}

minx::MinxConfig CesClient::clientConfig(const std::string& name) {
  minx::MinxConfig c{name};
  c.recvBuffersSize = CLIENT_RECV_BUFFERS;
  c.spamFilterWidth = CLIENT_SPAM_FILTER_WIDTH;
  return c;
}

CesClient::~CesClient() {
  LOGTRACE << "~CesClient";
  stop();
  LOGTRACE << "~CesClient done";
}

void CesClient::setKey(const KeyPair& keyPair) { keyPair_ = keyPair; }

bool CesClient::start(uint16_t localPort) {
  LOGTRACE << "start";
  // Never let a transport-layer exception (e.g. thread/socket creation hitting
  // a sandboxed compute child's RLIMIT_AS/RLIMIT_NOFILE) propagate to callers:
  // every caller already treats false as "could not start". This keeps the Lua
  // networking APIs (ces.ping / ces.remote_*) from throwing into the VM.
  bool ok = false;
  try {
    ok = transport_->start(localPort);
  } catch (const std::exception& e) {
    LOGDEBUG << "start threw" << SVAR(e.what());
    return false;
  }
  LOGTRACE << "start done" << VAR(ok);
  return ok;
}

bool CesClient::stop() {
  if (!transport_)
    return true;
  LOGTRACE << "stop";
  transport_->stop();
  LOGTRACE << "stop done";
  return true;
}

bool CesClient::connect() {
  if (connected_) {
    disconnect();
  }
  LOGTRACE << "connect";

  // getInfo sends up to tries_ times and waits retryIntervalMs_ for each
  // reply, so one call is the whole budget. A retry loop here would square
  // it: a dead server would cost tries_ * tries_ waits.
  try {
    if (getInfo()) {
      LOGTRACE << "connect ok";
      return connected_ = true;
    }
  } catch (const std::exception& e) {
    LOGDEBUG << "connect threw" << SVAR(e.what());
    return connected_ = false;
  }

  LOGTRACE << "connect failed: no reply";
  return connected_ = false;
}

bool CesClient::disconnect() {
  if (!connected_) {
    return true;
  }
  LOGTRACE << "disconnect";
  serverKey_ = {};
  serverMinDiff_ = 0;
  serverMinPoWTimestamp_ = 0;
  serverTicket_ = 0;
  serverTicketLastTime_ = 0;
  serverPowEngine_ = -1;
  connected_ = false;
  return true;
}

bool CesClient::setRemoteEndpoint(
  const boost::asio::ip::udp::endpoint& serverEndpoint) {
  // Move the fence to the new server before redirecting sends.
  {
    std::lock_guard<std::mutex> lk(targetMutex_);
    currentTarget_ = normalizeV6(serverEndpoint);
  }
  if (!transport_->setRemoteEndpoint(serverEndpoint))
    return false;
  // Drop per-peer session state; the next connect() re-handshakes.
  disconnect();
  return true;
}

bool CesClient::setRemoteEndpoint(
  const boost::asio::ip::tcp::endpoint& proxyEndpoint) {
  // TCP mode has no inbound address fence, so currentTarget_ is left alone.
  if (!transport_->setRemoteEndpoint(proxyEndpoint))
    return false;
  disconnect();
  return true;
}

bool CesClient::isCurrentPeer(const minx::SockAddr& addr) const {
  // TCP proxy mode has a single fixed peer (the proxy); no address fence.
  if (transport_ && transport_->isTcp()) return true;
  std::lock_guard<std::mutex> lk(targetMutex_);
  return normalizeV6(addr) == currentTarget_;
}

bool CesClient::getInfo() {
  LOGTRACE << "getInfo";
  minx::MinxGetInfo msg{0, transport_->generatePassword(), {}};

  uint64_t g = serverInfoGen_;
  for (int i = 0; i < tries_; ++i) {
    LOGTRACE << "getInfo send message" << VAR(i) << VAR(tries_);
    transport_->sendGetInfo(msg);
    LOGTRACE << "getInfo wait for reply";
    auto res =
      answered_.waitFor(retryIntervalMs_, [&]() { return g < serverInfoGen_; });
    switch (res) {
    case ces::WaitResult::Success:
      LOGTRACE << "getInfo got new info";
      return true;
    case ces::WaitResult::Interrupted:
      LOGTRACE << "getInfo interrupted";
      return false;
    case ces::WaitResult::Timeout:
      break;
    }
    LOGTRACE << "getInfo timeout; retrying..." << VAR(i) << VAR(tries_);
  }
  LOGTRACE << "getInfo out of tries, failed";
  return false;
}

int CesClient::proveWork(const minx::MinxProveWork& msg,
                         minx::Hash& beneficiary, uint64_t& creditAmount,
                         uint64_t& time) {

  if (!ensureServerTicket()) {
    LOGTRACE << "proveWork can't get a server ticket for minx prove work";
    return minx::MINX_SOLUTION_UNKNOWN;
  }

  LOGTRACE << "proveWork";

  for (int i = 0; i < tries_; ++i) {
    // Fresh password (server spends on first receive)
    minx::MinxProveWork pwmsg{msg.version,
                              transport_->generatePassword(),
                              serverTicket_,
                              msg.ckey,
                              msg.hdata,
                              msg.time,
                              msg.nonce,
                              msg.solution,
                              msg.data};  // carry the appData (hdata commits to
                                          // it); dropping it here is why a mined
                                          // server's address never reached the
                                          // peer it mined — inbound discovery.

    // Capture gen right before sending so stale responses are already behind us
    uint64_t g = proveWorkGen_;

    LOGTRACE << "proveWork sending message" << VAR(i) << VAR(tries_);
    transport_->sendProveWork(pwmsg);
    LOGTRACE << "proveWork waiting for receipt";

    // Inner loop: wait for a gen bump, drain mismatched responses
    int staleCount = 0;
    while (staleCount < tries_) {
      auto res =
        answered_.waitFor(retryIntervalMs_, [&]() { return g < proveWorkGen_; });

      if (res == ces::WaitResult::Interrupted)
        return minx::MINX_SOLUTION_UNKNOWN;

      if (res == ces::WaitResult::Timeout) {
        LOGTRACE << "proveWork timeout; retrying..." << VAR(i)
                 << VAR(tries_);
        break; // retry send
      }

      // Got a response — check if it's for our solution
      if (proveWorkSolHash_ == msg.solution) {
        LOGTRACE << "proveWork got a receipt" << BVAR(proveWorkBeneficiary_)
                 << VAR(proveWorkCreditAmount_)
                 << VAR(proveWorkServerTimeSecsEpoch_)
                 << BVAR(proveWorkSolHash_);
        beneficiary = proveWorkBeneficiary_;
        if (beneficiary != msg.ckey) {
          LOGWARNING << "proveWork server informed mismatched beneficiary"
                     << BVAR(beneficiary) << BVAR(msg.ckey);
        }
        creditAmount = proveWorkCreditAmount_;
        time = proveWorkServerTimeSecsEpoch_;
        return minx::MINX_SOLUTION_SPENT;
      }

      // Stale response for a different solution — drain it and keep waiting
      // without re-sending (the server already has our request)
      LOGTRACE << "proveWork got stale receipt for another solution; draining"
               << BVAR(proveWorkSolHash_) << BVAR(msg.solution);
      g = proveWorkGen_;
      staleCount++;
    }
  }

  LOGTRACE << "proveWork failed to get a receipt; querying PoW status...";

  // The server spent our ticket on the solution, and only an answer gives a new
  // one. With the used ticket it drops the query.
  if (!getInfo()) {
    LOGTRACE << "proveWork can't get a server ticket for queryPoW";
    return minx::MINX_SOLUTION_UNKNOWN;
  }

  CesUnsignedQuerySolution cesUnsignedQuerySolution{msg.time, msg.solution};

  for (int i = 0; i < tries_; ++i) {
    // Fresh password each retry
    minx::MinxMessage pqmsg{0, transport_->generatePassword(), serverTicket_,
                            cesUnsignedQuerySolution.toBytes()};
    uint64_t g = solQueryGen_;

    LOGTRACE << "proveWork queryPoW sending message" << VAR(i)
             << VAR(tries_);
    transport_->sendMessage(pqmsg);
    LOGTRACE << "proveWork queryPoW waiting for reply";

    int staleCount = 0;
    while (staleCount < tries_) {
      auto res =
        answered_.waitFor(retryIntervalMs_, [&]() { return g < solQueryGen_; });

      if (res == ces::WaitResult::Interrupted) {
        LOGTRACE << "proveWork queryPoW interrupted";
        return minx::MINX_SOLUTION_UNKNOWN;
      }

      if (res == ces::WaitResult::Timeout) {
        LOGTRACE << "proveWork queryPoW timeout; retrying..." << VAR(i)
                 << VAR(tries_);
        break; // retry send
      }

      if (solQueryHash_ == msg.solution) {
        LOGTRACE << "proveWork queryPoW got answer" << VAR(solQueryCode_)
                 << BVAR(solQueryHash_);
        beneficiary = {};
        creditAmount = 0;
        time = 0;
        return solQueryCode_;
      }

      LOGTRACE << "proveWork queryPoW got stale answer; draining"
               << BVAR(solQueryHash_) << BVAR(msg.solution);
      g = solQueryGen_;
      staleCount++;
    }
  }
  LOGTRACE << "proveWork queryPoW out of tries";
  return minx::MINX_SOLUTION_UNKNOWN;
}

uint8_t CesClient::queryAccount(const ces::HashPrefix& accountMapKey,
                                int64_t& balance, uint32_t& nonce,
                                ces::HashPrefix& lastXferDest,
                                uint64_t& lastXferAmount,
                                uint32_t& lastXferTime) {
  LOGTRACE << "queryAccount";
  if (!ensureServerTicket())
    return CES_ERROR_INTERNAL;

  CesUnsignedQueryAccount cesUnsignedQueryAccount{accountMapKey};
  minx::MinxMessage msg{0, transport_->generatePassword(), serverTicket_,
                        cesUnsignedQueryAccount.toBytes()};

  uint64_t g = accQueryGen_;
  int staleCount = 0;
  for (int i = 0; i < tries_; ++i) {
    LOGTRACE << "query account sending message" << VAR(i) << VAR(tries_);
    transport_->sendMessage(msg);
    LOGTRACE << "query account waiting for reply";
    auto res =
      answered_.waitFor(retryIntervalMs_, [&]() { return g < accQueryGen_; });

    switch (res) {
    case ces::WaitResult::Success:
      if (accQueryId_ != accountMapKey) {
        LOGTRACE << "got queryAccount response mismatched ID; ignoring";
        g = accQueryGen_;
        if (++staleCount < tries_) { --i; }
        continue;
      }
      balance = accQueryBal_;
      nonce = accQueryNonce_;
      lastXferDest = accQueryLastXferDest_;
      lastXferAmount = accQueryLastXferAmount_;
      lastXferTime = accQueryLastXferTime_;
      return CES_OK;
    case ces::WaitResult::Interrupted:
      return CES_ERROR_INTERNAL;
    case ces::WaitResult::Timeout:
      break;
    }
    LOGTRACE << "queryAccount timeout; retrying..." << VAR(i)
             << VAR(tries_);
  }
  return CES_ERROR_TIMEOUT;
}

uint8_t CesClient::queryAccount(const ces::HashPrefix& accountMapKey,
                                int64_t& balance, uint32_t& nonce) {
  ces::HashPrefix xd{};
  uint64_t xa = 0;
  uint32_t xt = 0;
  return queryAccount(accountMapKey, balance, nonce, xd, xa, xt);
}

uint8_t CesClient::getMyNonce(uint32_t& outNextNonce) {
  const HashPrefix myId = Account::getMapKey(keyPair_.getPublicKeyAsHash());
  int64_t balance = 0;
  uint32_t nonce = 0;
  const auto query = [&] {
    if (!ensureServerTicket()) return ces::WaitResult::Interrupted;
    const CesQueryNonce req{myId, transport_->generatePassword()};
    int sent = 0;
    return ask(req.toBytes(), nonceGen_, sent, [&] {
      std::lock_guard<std::mutex> lk(nonceMutex_);
      if (nonceResult_.challenge != req.challenge ||
          nonceResult_.accountMapKey != myId)
        return false;
      balance = nonceResult_.balance;
      nonce = nonceResult_.nonce;
      return true;
    });
  };
  auto res = query();
  // The server drops a question with a ticket that it does not know: one that an
  // earlier request used, or one from before its restart. Ask one more time with
  // a new ticket, but only the same server: the caller compared its key before
  // this operation, and an INFO is not signed.
  const Hash server = serverKey_;
  if (res == ces::WaitResult::Timeout && getInfo() && serverKey_ == server)
    res = query();
  if (res != ces::WaitResult::Success) return CES_ERROR_UNREACHABLE;
  // A key with no account (all zeros) or with an unpaid bill can pay nothing. A
  // request that it signs now would be good when the first credits come.
  if (balance == 0 && nonce == 0) return CES_ERROR_ORIGIN_NOT_FOUND;
  if (balance < 0) return CES_ERROR_INSUFFICIENT_BALANCE;
  outNextNonce = nonce + 1;
  return CES_OK;
}

uint8_t CesClient::queryAccountSigned(const ces::HashPrefix& accountMapKey,
                                      uint8_t items,
                                      std::vector<AccountEntry>& accounts) {
  LOGTRACE << "queryAccountSigned";
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;

  Hash myFullKey = keyPair_.getPublicKeyAsHash();
  HashPrefix myId = Account::getMapKey(myFullKey);

  CesQueryAccount req;
  req.originId = myFullKey;
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.queryId = accountMapKey;
  req.items = items;

  uint8_t rc = sendSigned(req, accSignedQueryGen_, accSignedQueryResultCode_,
                          [&] {
    return accSignedQueryReqNonce_ == reqNonce &&
           accSignedQueryOriginId_ == myId;
  });

  if (rc != CES_ERROR_INTERNAL && rc != CES_ERROR_TIMEOUT) {
    if (accSignedQueryResultCode_ == CES_OK)
      accounts = accSignedQueryAccounts_;
    else
      accounts.clear();
  }
  return rc;
}

uint8_t CesClient::transfer(const ces::Hash& dest, uint64_t amount,
                            int64_t& newOriginBal) {
  LOGTRACE << "transfer (safe)";
  newOriginBal = std::numeric_limits<int64_t>::max();
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;

  CesTransfer req;
  req.originId = keyPair_.getPublicKeyAsHash();
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.destKey = dest;
  req.amount = amount;

  const HashPrefix myId = Account::getMapKey(req.originId);
  uint8_t rc = sendSigned(req, transferGen_, transferResultCode_, [&] {
    return transferResultNonce_ == reqNonce && transferResultOriginId_ == myId;
  });
  if (rc != CES_ERROR_INTERNAL && rc != CES_ERROR_TIMEOUT)
    newOriginBal = transferNewOriginBal_;
  return rc;
}

uint8_t CesClient::openTransfer(const ces::Hash& dest, uint64_t amount,
                                int64_t& newOriginBal) {
  LOGTRACE << "openTransfer";
  newOriginBal = std::numeric_limits<int64_t>::max();
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;

  CesOpenTransfer req;
  req.originId = keyPair_.getPublicKeyAsHash();
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.destKey = dest;
  req.amount = amount;
  req.time = getMicrosSinceEpoch();

  const HashPrefix myId = Account::getMapKey(req.originId);
  uint8_t rc = sendSigned(req, openTransferGen_, openTransferResultCode_, [&] {
    return openTransferResultNonce_ == reqNonce &&
           openTransferResultOriginId_ == myId;
  });
  if (rc != CES_ERROR_INTERNAL && rc != CES_ERROR_TIMEOUT)
    newOriginBal = openTransferNewOriginBal_;
  return rc;
}

uint8_t CesClient::createPayment(const ces::Hash& dest, uint64_t amount,
                                 uint8_t days, int64_t& newOriginBal) {
  LOGTRACE << "createPayment";
  newOriginBal = std::numeric_limits<int64_t>::max();
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;

  CesCreatePayment req;
  req.originId = keyPair_.getPublicKeyAsHash();
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.destKey = dest;
  req.amount = amount;
  req.days = days;

  const HashPrefix myId = Account::getMapKey(req.originId);
  uint8_t rc = sendSigned(req, createPaymentGen_, createPaymentResultCode_, [&] {
    return createPaymentResultNonce_ == reqNonce &&
           createPaymentResultOriginId_ == myId;
  });
  if (rc != CES_ERROR_INTERNAL && rc != CES_ERROR_TIMEOUT)
    newOriginBal = createPaymentNewOriginBal_;
  return rc;
}

uint8_t CesClient::crossTransfer(const ces::Hash& dest, uint64_t amount,
                                 const std::string& destServer,
                                 int64_t& newOriginBal) {
  LOGTRACE << "crossTransfer";
  newOriginBal = std::numeric_limits<int64_t>::max();
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;

  CesCrossTransfer req;
  req.originId = keyPair_.getPublicKeyAsHash();
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.destKey = dest;
  req.amount = amount;
  req.destServer = destServer;

  const HashPrefix myId = Account::getMapKey(req.originId);
  uint8_t rc = sendSigned(req, crossTransferGen_, crossTransferResultCode_, [&] {
    return crossTransferResultNonce_ == reqNonce &&
           crossTransferResultOriginId_ == myId;
  });
  if (rc != CES_ERROR_INTERNAL && rc != CES_ERROR_TIMEOUT)
    newOriginBal = crossTransferNewOriginBal_;
  return rc;
}

uint8_t CesClient::bulkTransfer(const std::vector<BulkTransferItem>& transfers,
                                int64_t& newOriginBal, uint8_t& successfulCount) {
  LOGTRACE << "bulkTransfer";
  newOriginBal = std::numeric_limits<int64_t>::max();
  successfulCount = 0;
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;

  Hash myFullKey = keyPair_.getPublicKeyAsHash();

  CesBulkTransfer req;
  req.originId = myFullKey;
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.transfers = transfers;

  const HashPrefix myId = Account::getMapKey(myFullKey);
  const uint64_t answers = bulkTransferGen_;
  auto answered = [&] {
    return bulkTransferResultNonce_ == reqNonce &&
           bulkTransferResultOriginId_ == myId;
  };
  uint8_t rc = sendSigned(req, bulkTransferGen_, bulkTransferResultCode_, answered);

  if (rc != CES_ERROR_TIMEOUT && bulkTransferGen_ > answers && answered()) {
    newOriginBal = bulkTransferNewOriginBal_;
    successfulCount = bulkTransferSuccessfulCount_;
    return rc;
  }

  // No reply: the outcome is unknown (a partial bulk advances the nonce too, so a
  // nonce check can't distinguish full from partial). Report the explicit unknown
  // sentinel rather than guessing a count; callers needing the result re-query
  // the destinations.
  successfulCount = BULK_COUNT_UNKNOWN;
  return rc;
}

bool CesClient::preparePoWEngine(const std::function<bool()>& goOn) {
  if (!ensureServerTicket()) {
    LOGDEBUG << "mine can't refresh ticket / info";
    return false;
  }
  transport_->createPoWEngine(serverKey_);
  while (!transport_->checkPoWEngine(serverKey_)) {
    if ((goOn && !goOn()) || !ces::sleep(POW_INIT_POLL_MS))
      return false;
  }
  return true;
}

std::optional<minx::MinxProveWork>
CesClient::mine(const uint8_t extraDifficulty,
                const std::map<std::string, std::string>& appData,
                int numThreads, uint64_t startNonce, uint64_t maxIters) {
  LOGTRACE << "mine";
  if (!preparePoWEngine())
    return {};

  // Serialize app data and compute hdata = SHA256(serialized)
  minx::Hash hdata = {};
  std::vector<char> serializedData;
  if (!appData.empty()) {
    // Use logkv serialization
    size_t sz = logkv::serializer<std::map<std::string, std::string>>::get_size(appData);
    serializedData.resize(sz);
    logkv::serializer<std::map<std::string, std::string>>::write(
      serializedData.data(), sz, appData);
  }
  // Always hash (empty payload → hash of empty = deterministic)
  CryptoPP::SHA256().CalculateDigest(
    hdata.data(),
    reinterpret_cast<const uint8_t*>(serializedData.data()),
    serializedData.size());

  int targetDiff = serverMinDiff_ + extraDifficulty;
  auto myPubKey = keyPair_.getPublicKeyAsHash();
  // A search from the same nonce in the same second finds the solution that was
  // just sent, so each search starts at a random nonce.
  startNonce += transport_->generatePassword() >> 2;
  auto result = transport_->proveWork(myPubKey, hdata, serverKey_, targetDiff,
                                       numThreads, startNonce, maxIters);

  // Attach serialized data to the PoW message
  if (result && !serializedData.empty())
    result->data = std::move(serializedData);

  return result;
}

// =============================================================================
// ASSET OPERATIONS
// =============================================================================

uint8_t CesClient::createAsset(const Hash& assetId, const AssetData& content,
                               uint16_t days, bool private_, bool immutable,
                               bool ownerPays) {
  LOGTRACE << "createAsset";
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;

  Hash myFullKey = keyPair_.getPublicKeyAsHash();
  HashPrefix myId = Account::getMapKey(myFullKey);

  // The day field has 12 bits.
  days = std::min<uint16_t>(days, 0x0FFF);

  CesCreateAsset req;
  req.ownerId = myFullKey;
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.assetId = assetId;
  req.content = content;
  req.amount = assetBalance(days, private_, /*aowned=*/false, immutable, ownerPays);
  req.price = 0;

  return sendSigned(req, createAssetGen_, createAssetResultCode_, [&] {
    return createAssetResultNonce_ == reqNonce &&
           createAssetResultOriginId_ == myId;
  });
}

uint8_t CesClient::createAssetRange(const Hash& firstKey, uint32_t count,
                                    uint16_t days) {
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;
  Hash myFullKey = keyPair_.getPublicKeyAsHash();
  HashPrefix myId = Account::getMapKey(myFullKey);
  CesCreateAssetRange req;
  req.ownerId = myFullKey;
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.firstKey = firstKey;
  req.count = count;
  // The higher bits are flags on the wire.
  req.days = std::min<uint16_t>(days, 0x0FFF);
  return sendSigned(req, createAssetRangeGen_, createAssetRangeResultCode_, [&] {
    return createAssetRangeResultNonce_ == reqNonce &&
           createAssetRangeResultOriginId_ == myId;
  });
}

uint8_t CesClient::writeAlias(uint32_t aliasId, uint16_t offset,
                              const ces::Bytes& bytes, uint32_t& outAliasId) {
  outAliasId = 0;
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;
  Hash myFullKey = keyPair_.getPublicKeyAsHash();
  HashPrefix myId = Account::getMapKey(myFullKey);
  CesSetAlias req;
  req.originId = myFullKey;
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.aliasId = aliasId;
  req.offset = offset;
  req.bytes = bytes;
  uint8_t rc = sendSigned(req, setAliasGen_, setAliasResultCode_, [&] {
    return setAliasResultNonce_ == reqNonce &&
           setAliasResultOriginId_ == myId;
  });
  if (rc == CES_OK)
    outAliasId = setAliasResultId_;
  return rc;
}

uint8_t CesClient::deleteAlias() {
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;
  Hash myFullKey = keyPair_.getPublicKeyAsHash();
  HashPrefix myId = Account::getMapKey(myFullKey);
  CesDeleteAlias req;
  req.originId = myFullKey;
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  return sendSigned(req, deleteAliasGen_, deleteAliasResultCode_, [&] {
    return deleteAliasResultNonce_ == reqNonce &&
           deleteAliasResultOriginId_ == myId;
  });
}

uint8_t CesClient::readAlias(uint32_t aliasId, uint16_t offset,
                             uint16_t length, ces::Bytes& outBytes,
                             bool& outFound) {
  if (!ensureServerTicket())
    return CES_ERROR_INTERNAL;
  CesQueryAlias req{aliasId, offset, length};
  minx::MinxMessage msg{0, transport_->generatePassword(), serverTicket_,
                        req.toBytes()};
  uint64_t g = queryAliasGen_;
  int staleCount = 0;
  for (int i = 0; i < tries_; ++i) {
    transport_->sendMessage(msg);
    auto res =
      answered_.waitFor(retryIntervalMs_, [&]() { return g < queryAliasGen_; });
    switch (res) {
    case ces::WaitResult::Success:
      if (queryAliasResultId_ != aliasId ||
          queryAliasResultOffset_ != offset) {
        g = queryAliasGen_;
        if (++staleCount < tries_) { --i; }
        continue;
      }
      outFound = queryAliasResultFound_ != 0;
      outBytes = queryAliasResultBytes_;
      return CES_OK;
    case ces::WaitResult::Interrupted:
      return CES_ERROR_INTERNAL;
    case ces::WaitResult::Timeout:
      break;
    }
  }
  return CES_ERROR_TIMEOUT;
}

uint8_t CesClient::registerKeyName(const ces::Bytes& name) {
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;
  Hash myFullKey = keyPair_.getPublicKeyAsHash();
  HashPrefix myId = Account::getMapKey(myFullKey);
  CesRegisterKeyName req;
  req.originId = myFullKey;
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.name = name;
  return sendSigned(req, registerKeyNameGen_, registerKeyNameResultCode_, [&] {
    return registerKeyNameResultNonce_ == reqNonce &&
           registerKeyNameResultOriginId_ == myId;
  });
}

uint8_t CesClient::clearKeyName() {
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;
  Hash myFullKey = keyPair_.getPublicKeyAsHash();
  HashPrefix myId = Account::getMapKey(myFullKey);
  CesClearKeyName req;
  req.originId = myFullKey;
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  return sendSigned(req, clearKeyNameGen_, clearKeyNameResultCode_, [&] {
    return clearKeyNameResultNonce_ == reqNonce &&
           clearKeyNameResultOriginId_ == myId;
  });
}

uint8_t CesClient::queryKeyName(const Hash& key, ces::Bytes& outName,
                                bool& outFound) {
  if (!ensureServerTicket())
    return CES_ERROR_INTERNAL;
  CesQueryKeyName req;
  req.key = key;
  minx::MinxMessage msg{0, transport_->generatePassword(), serverTicket_,
                        req.toBytes()};
  uint64_t g = queryKeyNameGen_;
  int staleCount = 0;
  for (int i = 0; i < tries_; ++i) {
    transport_->sendMessage(msg);
    auto res = answered_.waitFor(retryIntervalMs_,
                            [&]() { return g < queryKeyNameGen_; });
    switch (res) {
    case ces::WaitResult::Success:
      if (queryKeyNameResultKey_ != key) {
        g = queryKeyNameGen_;
        if (++staleCount < tries_) { --i; }
        continue;
      }
      outFound = queryKeyNameResultFound_ != 0;
      outName = queryKeyNameResultName_;
      return CES_OK;
    case ces::WaitResult::Interrupted:
      return CES_ERROR_INTERNAL;
    case ces::WaitResult::Timeout:
      break;
    }
  }
  return CES_ERROR_TIMEOUT;
}

uint8_t CesClient::queryKeyNameByName(const ces::Bytes& name, Hash& outKey,
                                      bool& outFound) {
  // Nobody has a name of more than 32 bytes. It does not go to the server: it can
  // be a private key that a person typed in place of a public key.
  if (name.size() > KEYNAME_NAME_BYTES) {
    outFound = false;
    return CES_OK;
  }
  if (!ensureServerTicket())
    return CES_ERROR_INTERNAL;
  CesQueryKeyNameByName req;
  req.name = name;
  minx::MinxMessage msg{0, transport_->generatePassword(), serverTicket_,
                        req.toBytes()};
  uint64_t g = qknByNameGen_;
  int staleCount = 0;
  for (int i = 0; i < tries_; ++i) {
    transport_->sendMessage(msg);
    auto res = answered_.waitFor(retryIntervalMs_,
                            [&]() { return g < qknByNameGen_; });
    switch (res) {
    case ces::WaitResult::Success:
      if (qknByNameResultName_ != name) {  // stale reply from a prior lookup
        g = qknByNameGen_;
        if (++staleCount < tries_) { --i; }
        continue;
      }
      outFound = qknByNameResultFound_ != 0;
      outKey = qknByNameResultKey_;
      return CES_OK;
    case ces::WaitResult::Interrupted:
      return CES_ERROR_INTERNAL;
    case ces::WaitResult::Timeout:
      break;
    }
  }
  return CES_ERROR_TIMEOUT;
}

uint8_t CesClient::queryKeyNameByNameSigned(const ces::Bytes& name,
                                            Hash& outKey, bool& outFound) {
  if (name.size() > KEYNAME_NAME_BYTES) {   // as in queryKeyNameByName
    outFound = false;
    return CES_OK;
  }
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;

  CesSignedQueryKeyNameByName req;
  req.originId = keyPair_.getPublicKeyAsHash();
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.challenge = transport_->generatePassword();
  req.name = name;

  const HashPrefix myId = Account::getMapKey(req.originId);
  CesSignedQueryKeyNameByNameResult answer;
  const uint8_t rc = sendSigned(req, qknSignedGen_, answer.rcode, [&] {
    std::lock_guard<std::mutex> lk(qknSignedMutex_);
    answer = qknSignedResult_;
    return answer.challenge == req.challenge && answer.reqNonce == reqNonce &&
           answer.originId == myId;
  });
  if (rc == CES_OK) {
    outFound = answer.found != 0;
    outKey = answer.key;
  }
  return rc;
}

uint8_t CesClient::updateAsset(const Hash& assetId, const HashPrefix& newOwner,
                               const AssetData& content, uint32_t price) {
  LOGTRACE << "updateAsset";
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;

  Hash myFullKey = keyPair_.getPublicKeyAsHash();
  HashPrefix myId = Account::getMapKey(myFullKey);

  CesUpdateAsset req;
  req.ownerId = myFullKey;
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.assetId = assetId;
  req.content = content;
  req.price = price;
  req.newOwnerId = newOwner;

  return sendSigned(req, updateAssetGen_, updateAssetResultCode_, [&] {
    return updateAssetResultNonce_ == reqNonce &&
           updateAssetResultOwnerId_ == myId;
  });
}

uint8_t CesClient::updateAssetMeta(const Hash& assetId,
                                   const HashPrefix& newOwner, uint32_t price) {
  LOGTRACE << "updateAssetMeta";
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;

  Hash myFullKey = keyPair_.getPublicKeyAsHash();
  HashPrefix myId = Account::getMapKey(myFullKey);

  CesUpdateAssetMeta req;
  req.ownerId = myFullKey;
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.assetId = assetId;
  req.newOwnerId = newOwner;
  req.price = price;

  return sendSigned(req, updateAssetMetaGen_, updateAssetMetaResultCode_, [&] {
    return updateAssetMetaResultNonce_ == reqNonce &&
           updateAssetMetaResultOwnerId_ == myId;
  });
}

uint8_t CesClient::setAssetOwnerPays(const Hash& assetId, bool ownerPays) {
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;
  Hash myFullKey = keyPair_.getPublicKeyAsHash();
  HashPrefix myId = Account::getMapKey(myFullKey);
  CesSetAssetOwnerPays req;
  req.ownerId = myFullKey;
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.assetId = assetId;
  req.ownerPays = ownerPays ? 1 : 0;
  return sendSigned(req, setAssetOwnerPaysGen_, setAssetOwnerPaysResultCode_, [&] {
    return setAssetOwnerPaysResultNonce_ == reqNonce &&
           setAssetOwnerPaysResultOwnerId_ == myId;
  });
}

uint8_t CesClient::updateAssetFast(const Hash& assetId,
                                   const AssetData& content) {
  LOGTRACE << "updateAssetFast";
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;

  Hash myFullKey = keyPair_.getPublicKeyAsHash();
  HashPrefix myId = Account::getMapKey(myFullKey);

  CesUpdateAssetFast req;
  req.ownerId = myFullKey;
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.assetId = assetId;
  req.content = content;

  return sendSigned(req, updateAssetFastGen_, updateAssetFastResultCode_, [&] {
    return updateAssetFastResultNonce_ == reqNonce &&
           updateAssetFastResultOwnerId_ == myId;
  });
}

uint8_t CesClient::fundAsset(const Hash& assetId, uint16_t days) {
  LOGTRACE << "fundAsset";
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;

  Hash myFullKey = keyPair_.getPublicKeyAsHash();
  HashPrefix myId = Account::getMapKey(myFullKey);

  CesFundAsset req;
  req.originId = myFullKey;
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.assetId = assetId;
  req.amount = days;

  return sendSigned(req, fundAssetGen_, fundAssetResultCode_, [&] {
    return fundAssetResultNonce_ == reqNonce &&
           fundAssetResultOriginId_ == myId;
  });
}

uint8_t CesClient::buyAsset(const Hash& assetId, uint64_t amount) {
  LOGTRACE << "buyAsset";
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;

  Hash myFullKey = keyPair_.getPublicKeyAsHash();
  HashPrefix myId = Account::getMapKey(myFullKey);

  CesBuyAsset req;
  req.originId = myFullKey;
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.assetId = assetId;
  req.priceLimit = amount;

  return sendSigned(req, buyAssetGen_, buyAssetResultCode_, [&] {
    return buyAssetResultNonce_ == reqNonce &&
           buyAssetResultOriginId_ == myId;
  });
}

uint8_t CesClient::giveAsset(const Hash& assetId, const HashPrefix& newOwner) {
  LOGTRACE << "giveAsset";
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;

  Hash myFullKey = keyPair_.getPublicKeyAsHash();
  HashPrefix myId = Account::getMapKey(myFullKey);

  CesGiveAsset req;
  req.ownerId = myFullKey;
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.assetId = assetId;
  req.newOwnerId = newOwner;

  return sendSigned(req, giveAssetGen_, giveAssetResultCode_, [&] {
    return giveAssetResultNonce_ == reqNonce &&
           giveAssetResultOwnerId_ == myId;
  });
}

uint8_t CesClient::runAsset(const Hash& assetId, uint64_t budget,
                            const ces::Bytes& input,
                            uint64_t& outVmError, uint64_t& outBudgetUsed,
                            ces::Bytes& outOutput,
                            bool nonceless,
                            uint64_t allowance) {
  LOGTRACE << "runAsset";
  if (input.size() > MAX_INPUT_BYTES)
    return CES_ERROR_BAD_INPUT;
  if (!ensureServerTicket())
    return CES_ERROR_INTERNAL;

  uint32_t reqNonce;
  if (nonceless) {
    reqNonce = CES_NONCELESS;
  } else {
    if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;
  }

  Hash myFullKey = keyPair_.getPublicKeyAsHash();
  HashPrefix myId = Account::getMapKey(myFullKey);

  CesRunAsset req;
  req.originId = myFullKey;
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.assetId = assetId;
  req.budget = budget;
  req.allowance = allowance;
  // Only a nonceless run needs a time, for its dedup window. With a nonce, a time
  // after the clock of the server means "run it then".
  req.time = nonceless ? getMicrosSinceEpoch() : 0;
  req.input = input;

  // Nonceless mode uses a server-assigned nonce, so the nonce match is
  // skipped — we only check originId.
  uint8_t rc = sendSigned(req, runAssetGen_, runAssetResultCode_, [&] {
    if (nonceless)
      return runAssetResultOriginId_ == myId;
    return runAssetResultNonce_ == reqNonce &&
           runAssetResultOriginId_ == myId;
  });

  if (rc != CES_ERROR_INTERNAL && rc != CES_ERROR_TIMEOUT) {
    outVmError = runAssetResultVmError_;
    outBudgetUsed = runAssetResultBudgetUsed_;
    outOutput = runAssetResultOutput_;
  }
  return rc;
}

uint8_t CesClient::runAlias(uint32_t aliasId, uint64_t budget,
                            const ces::Bytes& input,
                            uint64_t& outVmError, uint64_t& outBudgetUsed,
                            ces::Bytes& outOutput,
                            bool nonceless,
                            uint64_t allowance) {
  LOGTRACE << "runAlias";
  if (input.size() > MAX_INPUT_BYTES)
    return CES_ERROR_BAD_INPUT;
  if (!ensureServerTicket())
    return CES_ERROR_INTERNAL;

  uint32_t reqNonce;
  if (nonceless) {
    reqNonce = CES_NONCELESS;
  } else {
    if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;
  }

  Hash myFullKey = keyPair_.getPublicKeyAsHash();
  HashPrefix myId = Account::getMapKey(myFullKey);

  CesRunAlias req;
  req.originId = myFullKey;
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.aliasId = aliasId;
  req.budget = budget;
  req.allowance = allowance;
  req.time = nonceless ? getMicrosSinceEpoch() : 0;
  req.input = input;

  uint8_t rc = sendSigned(req, runAliasGen_, runAliasResultCode_, [&] {
    if (nonceless)
      return runAliasResultOriginId_ == myId;
    return runAliasResultNonce_ == reqNonce &&
           runAliasResultOriginId_ == myId;
  });

  if (rc != CES_ERROR_INTERNAL && rc != CES_ERROR_TIMEOUT) {
    outVmError = runAliasResultVmError_;
    outBudgetUsed = runAliasResultBudgetUsed_;
    outOutput = runAliasResultOutput_;
  }
  return rc;
}

uint8_t CesClient::gossip(const ces::Bytes& msg, uint64_t budget,
                          const Hash& dest) {
  LOGTRACE << "gossip";
  if (msg.size() > MAX_INPUT_BYTES)
    return CES_ERROR_BAD_INPUT;
  if (!ensureServerTicket())
    return CES_ERROR_INTERNAL;

  Hash myFullKey = keyPair_.getPublicKeyAsHash();
  HashPrefix myId = Account::getMapKey(myFullKey);

  CesGossip req;
  req.originId = myFullKey;
  req.serverId = getServerId();
  req.reqNonce = CES_NONCELESS;  // gossip dedups by msgId, not nonce
  req.authorId = myFullKey;
  req.dest = dest;
  req.budget = budget;
  req.time = getMicrosSinceEpoch();
  req.msg = msg;

  // Stable msgId = sha256(author || time || msg) so a retried send dedups
  // server-side instead of injecting a second flood.
  ces::Bytes seed;
  seed.insert(seed.end(), myFullKey.begin(), myFullKey.end());
  uint64_t t = req.time;
  for (int i = 0; i < 8; ++i)
    seed.push_back(static_cast<uint8_t>((t >> (i * 8)) & 0xff));
  seed.insert(seed.end(), msg.begin(), msg.end());
  CryptoPP::SHA256().CalculateDigest(req.msgId.data(), seed.data(), seed.size());

  return sendSigned(req, gossipGen_, gossipResultCode_,
                    [&] { return gossipResultOriginId_ == myId; });
}

uint8_t CesClient::queryAssetSigned(const Hash& assetId, uint8_t items,
                                    std::vector<AssetEntry>& assets) {
  LOGTRACE << "queryAsset";
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;

  CesQueryAsset req;
  req.originId = keyPair_.getPublicKeyAsHash();
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.assetId = assetId;
  req.items = items;

  // The answer does not name the asset. Only the nonce and the origin tie it to
  // this request.
  const HashPrefix myId = Account::getMapKey(req.originId);
  uint8_t rc = sendSigned(req, assetQueryGen_, assetQueryResultCode_, [&] {
    return assetQueryReqNonce_ == reqNonce && assetQueryOriginId_ == myId;
  });

  if (rc != CES_ERROR_INTERNAL && rc != CES_ERROR_TIMEOUT) {
    if (assetQueryResultCode_ == CES_OK)
      assets = assetQueryAssets_;
    else
      assets.clear();
  }
  return rc;
}

uint8_t CesClient::queryAsset(const Hash& assetId, HashPrefix& outOwner,
                              AssetData& outContent, uint16_t& outBalance,
                              uint32_t& outPrice) {
  LOGTRACE << "queryAsset (unsigned)";
  if (!ensureServerTicket())
    return CES_ERROR_INTERNAL;

  CesUnsignedQueryAsset req;
  req.assetId = assetId;

  minx::MinxMessage msg{0, transport_->generatePassword(), serverTicket_,
                        req.toBytes()};
  uint64_t g = assetUnsignedQueryGen_;
  int staleCount = 0;

  for (int i = 0; i < tries_; ++i) {
    transport_->sendMessage(msg);
    auto res = answered_.waitFor(retryIntervalMs_,
                            [&]() { return g < assetUnsignedQueryGen_; });

    switch (res) {
    case ces::WaitResult::Success:
      if (assetUnsignedQueryId_ != assetId) {
        LOGTRACE << "got queryAsset response mismatched ID; ignoring";
        g = assetUnsignedQueryGen_;
        if (++staleCount < tries_) { --i; }
        continue;
      }
      outOwner = assetUnsignedQueryOwner_;
      outContent = assetUnsignedQueryContent_;
      outBalance = assetUnsignedQueryBalance_;
      outPrice = assetUnsignedQueryPrice_;
      return CES_OK;

    case ces::WaitResult::Interrupted:
      return CES_ERROR_INTERNAL;
    case ces::WaitResult::Timeout:
      break;
    }
    LOGTRACE << "queryAsset timeout; retrying..." << VAR(i) << VAR(tries_);
  }
  return CES_ERROR_TIMEOUT;
}

uint8_t CesClient::queryPeerInfo(uint16_t index, uint16_t& outCount, bool& outFound,
                             Hash& outPubkey, std::string& outAddress) {
  if (!ensureServerTicket())
    return CES_ERROR_INTERNAL;

  CesUnsignedQueryPeerInfo req;
  req.index = index;
  minx::MinxMessage msg{0, transport_->generatePassword(), serverTicket_,
                        req.toBytes()};
  uint64_t g = peerQueryGen_;
  int staleCount = 0;

  for (int i = 0; i < tries_; ++i) {
    transport_->sendMessage(msg);
    auto res = answered_.waitFor(retryIntervalMs_,
                            [&]() { return g < peerQueryGen_; });
    switch (res) {
    case ces::WaitResult::Success:
      if (peerQueryIndex_ != index) {
        g = peerQueryGen_;
        if (++staleCount < tries_) { --i; }
        continue;
      }
      outCount = peerQueryCount_;
      outFound = peerQueryFound_ != 0;
      outPubkey = peerQueryPubkey_;
      {
        const auto& a = peerQueryAddress_;
        size_t n = 0;
        while (n < a.size() && a[n] != 0) ++n;
        outAddress.assign(reinterpret_cast<const char*>(a.data()), n);
      }
      return CES_OK;
    case ces::WaitResult::Interrupted:
      return CES_ERROR_INTERNAL;
    case ces::WaitResult::Timeout:
      break;
    }
  }
  return CES_ERROR_TIMEOUT;
}

uint8_t CesClient::queryServerInfo(std::vector<ServerInfoEntry>& outEntries) {
  LOGTRACE << "queryServerInfo";
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;

  Hash myFullKey = keyPair_.getPublicKeyAsHash();
  HashPrefix myId = Account::getMapKey(myFullKey);

  CesQueryServerInfo req;
  req.originId = myFullKey;
  req.serverId = getServerId();
  req.reqNonce = reqNonce;

  uint8_t rc = sendSigned(req, serverInfoExtGen_, serverInfoExtResultCode_, [&] {
    return serverInfoExtReqNonce_ == reqNonce &&
           serverInfoExtOriginId_ == myId;
  });

  if (rc != CES_ERROR_INTERNAL && rc != CES_ERROR_TIMEOUT) {
    if (serverInfoExtResultCode_ == CES_OK)
      outEntries = serverInfoExtEntries_;
    else
      outEntries.clear();
  }
  return rc;
}

uint8_t CesClient::queryBuiltinInfo(const std::string& name,
                                    std::vector<ServerInfoEntry>& outEntries) {
  LOGTRACE << "queryBuiltinInfo" << VAR(name);
  if (name.size() > 255)
    return CES_ERROR_BAD_INPUT;
  uint32_t reqNonce;
  if (const uint8_t rc = getMyNonce(reqNonce); rc != CES_OK) return rc;

  Hash myFullKey = keyPair_.getPublicKeyAsHash();
  HashPrefix myId = Account::getMapKey(myFullKey);

  CesQueryBuiltinInfo req;
  req.originId = myFullKey;
  req.serverId = getServerId();
  req.reqNonce = reqNonce;
  req.name = name;

  uint8_t rc = sendSigned(req, builtinInfoGen_, builtinInfoResultCode_, [&] {
    return builtinInfoReqNonce_ == reqNonce && builtinInfoOriginId_ == myId;
  });

  if (rc != CES_ERROR_INTERNAL && rc != CES_ERROR_TIMEOUT) {
    if (builtinInfoResultCode_ == CES_OK)
      outEntries = builtinInfoEntries_;
    else
      outEntries.clear();
  }
  return rc;
}

// =============================================================================
// MESSAGE DISPATCH
// =============================================================================

void CesClient::incomingInfo(const minx::SockAddr& addr,
                             const minx::MinxInfo& msg) {
  // INFO is unsigned and sets serverKey_; drop one from a previous server.
  if (!isCurrentPeer(addr)) return;
  // A connected client keeps the key of its handshake. Else a server could show
  // the key of another one, and then sign its answers with its own.
  if (connected_ && msg.skey != serverKey_) return;
  LOGTRACE << "incomingInfo" << VAR(msg.data.size());
  serverTicket_ = msg.gpassword;
  serverTicketLastTime_ = minx::getSecsSinceEpoch();
  if (msg.data.size() < 7) {
    LOGTRACE << "incomingInfo got broken data";
    return;
  }
  serverMinDiff_ = msg.difficulty;
  serverKey_ = msg.skey;
  minx::ConstBuffer buf(msg.data);
  serverMinSecsPoW_ = buf.get<uint8_t>();
  serverPendingPoWs_ = buf.get<uint16_t>();
  serverTps_ = buf.get<uint16_t>();
  serverRpcPort_ = buf.get<uint16_t>();
  const bool hasFlags = msg.data.size() >= 8;
  const uint8_t flags = hasFlags ? buf.get<uint8_t>() : 0;
  serverPowEngine_ = hasFlags ? (flags & 0x01) : -1;
  serverRefusesNonceless_ = (flags & 0x02) != 0;
  if (msg.data.size() >= 16) {
    const uint64_t there = buf.get<uint64_t>(), here = getMicrosSinceEpoch();
    if (here > there + CES_NONCELESS_FUTURE_DRIFT_US ||
        here + CES_NONCELESS_DEDUP_WINDOW_US < there)
      serverRefusesNonceless_ = true;
  }
  serverMinPoWTimestamp_ =
    minx::getSecsSinceEpoch() + serverMinSecsPoW_ * SECS_PER_MIN;
  ++serverInfoGen_;
  answered_.notify();
}

void CesClient::incomingApplication(const minx::SockAddr& addr,
                                    const uint8_t /* code */,
                                    const minx::Bytes& data) {
  if (!isCurrentPeer(addr)) return;
  if (appCallback_ && !data.empty())
    appCallback_(reinterpret_cast<const uint8_t*>(data.data()), data.size());
}

void CesClient::incomingMessage(const minx::SockAddr& addr,
                                const minx::MinxMessage& msg) {
  // Drop a straggler from a previous server before it clobbers serverTicket_.
  if (!isCurrentPeer(addr)) return;
  LOGTRACE << "incomingMessage";
  serverTicket_ = msg.gpassword;
  serverTicketLastTime_ = minx::getSecsSinceEpoch();

  if (msg.data.empty())
    return;

  minx::ConstBuffer buf(msg.data);
  uint8_t code = buf.get<uint8_t>();

  try {
    PublicKey verifier(serverKey_);

    // Deserialize a signed response, verify its signature, invoke the
    // per-response field-copy lambda, then bump the generation counter.
    // On sig-fail: log and do nothing (caller's request will retry or time
    // out normally).
    auto handleSigned = [&](auto res, const char* name,
                            std::atomic<uint64_t>& gen,
                            auto&& copy) {
      if (!res.fromBytes(msg.data, verifier)) {
        LOGTRACE << name << " result sig fail";
        return;
      }
      copy(res);
      ++gen;
      answered_.notify();
    };

    // Same as handleSigned but for unsigned responses (no verifier).
    auto handleUnsigned = [&](auto res, std::atomic<uint64_t>& gen,
                              auto&& copy) {
      res.fromBytes(msg.data);
      copy(res);
      ++gen;
      answered_.notify();
    };

    switch (code) {
    case CES_TRANSFER_RESULT:
      handleSigned(CesTransferResult{}, "transfer", transferGen_, [&](auto& r) {
        transferResultOriginId_ = r.originId;
        transferResultCode_ = r.rcode;
        transferResultNonce_ = r.reqNonce;
        transferNewOriginBal_ = r.originNewBalance;
      });
      break;

    case CES_OPEN_TRANSFER_RESULT:
      handleSigned(CesOpenTransferResult{}, "open transfer", openTransferGen_,
                   [&](auto& r) {
        openTransferResultOriginId_ = r.originId;
        openTransferResultCode_ = r.rcode;
        openTransferResultNonce_ = r.reqNonce;
        openTransferNewOriginBal_ = r.originNewBalance;
      });
      break;

    case CES_CREATE_PAYMENT_RESULT:
      handleSigned(CesCreatePaymentResult{}, "create payment",
                   createPaymentGen_, [&](auto& r) {
        createPaymentResultOriginId_ = r.originId;
        createPaymentResultCode_ = r.rcode;
        createPaymentResultNonce_ = r.reqNonce;
        createPaymentNewOriginBal_ = r.originNewBalance;
      });
      break;

    case CES_CROSS_TRANSFER_RESULT:
      handleSigned(CesCrossTransferResult{}, "cross transfer",
                   crossTransferGen_, [&](auto& r) {
        crossTransferResultOriginId_ = r.originId;
        crossTransferResultCode_ = r.rcode;
        crossTransferResultNonce_ = r.reqNonce;
        crossTransferNewOriginBal_ = r.originNewBalance;
      });
      break;

    case CES_BULK_TRANSFER_RESULT:
      handleSigned(CesBulkTransferResult{}, "bulk transfer", bulkTransferGen_,
                   [&](auto& r) {
        bulkTransferResultOriginId_ = r.originId;
        bulkTransferResultCode_ = r.rcode;
        bulkTransferSuccessfulCount_ = r.successfulCount;
        bulkTransferResultNonce_ = r.reqNonce;
        bulkTransferNewOriginBal_ = r.originNewBalance;
      });
      break;

    case CES_QUERY_ACCOUNT_RESULT:
      handleSigned(CesQueryAccountResult{}, "signed query account",
                   accSignedQueryGen_, [&](auto& r) {
        accSignedQueryOriginId_ = r.originId;
        accSignedQueryReqNonce_ = r.reqNonce;
        accSignedQueryResultCode_ = r.rcode;
        accSignedQueryAccounts_ = r.accounts;
      });
      break;

    case CES_SET_ALIAS_RESULT:
      handleSigned(CesSetAliasResult{}, "set alias", setAliasGen_,
                   [&](auto& r) {
        setAliasResultOriginId_ = r.originId;
        setAliasResultNonce_ = r.reqNonce;
        setAliasResultId_ = r.aliasId;
        setAliasResultCode_ = r.rcode;
      });
      break;

    case CES_DELETE_ALIAS_RESULT:
      handleSigned(CesDeleteAliasResult{}, "delete alias", deleteAliasGen_,
                   [&](auto& r) {
        deleteAliasResultOriginId_ = r.originId;
        deleteAliasResultNonce_ = r.reqNonce;
        deleteAliasResultCode_ = r.rcode;
      });
      break;

    case CES_QUERY_ALIAS_RESULT:
      handleUnsigned(CesQueryAliasResult{}, queryAliasGen_, [&](auto& r) {
        queryAliasResultId_ = r.aliasId;
        queryAliasResultOffset_ = r.offset;
        queryAliasResultBytes_ = r.bytes;
        queryAliasResultFound_ = r.found;
      });
      break;

    case CES_REGISTER_KEYNAME_RESULT:
      handleSigned(CesRegisterKeyNameResult{}, "register keyname",
                   registerKeyNameGen_, [&](auto& r) {
        registerKeyNameResultOriginId_ = r.originId;
        registerKeyNameResultNonce_ = r.reqNonce;
        registerKeyNameResultCode_ = r.rcode;
      });
      break;

    case CES_CLEAR_KEYNAME_RESULT:
      handleSigned(CesClearKeyNameResult{}, "clear keyname", clearKeyNameGen_,
                   [&](auto& r) {
        clearKeyNameResultOriginId_ = r.originId;
        clearKeyNameResultNonce_ = r.reqNonce;
        clearKeyNameResultCode_ = r.rcode;
      });
      break;

    case CES_QUERY_KEYNAME_RESULT:
      handleUnsigned(CesQueryKeyNameResult{}, queryKeyNameGen_, [&](auto& r) {
        queryKeyNameResultKey_ = r.key;
        queryKeyNameResultName_ = r.name;
        queryKeyNameResultFound_ = r.found;
      });
      break;

    case CES_QUERY_KEYNAME_BY_NAME_RESULT:
      handleUnsigned(CesQueryKeyNameByNameResult{}, qknByNameGen_,
                     [&](auto& r) {
        qknByNameResultName_ = r.name;
        qknByNameResultFound_ = r.found;
        qknByNameResultKey_ = r.key;
      });
      break;

    case CES_SIGNED_QUERY_KEYNAME_BY_NAME_RESULT:
      handleSigned(CesSignedQueryKeyNameByNameResult{}, "signed keyname by name",
                   qknSignedGen_, [&](auto& r) {
        std::lock_guard<std::mutex> lk(qknSignedMutex_);
        qknSignedResult_ = r;
      });
      break;

    case CES_UNSIGNED_QUERY_ACCOUNT_RESULT:
      handleUnsigned(CesUnsignedQueryAccountResult{}, accQueryGen_,
                     [&](auto& r) {
        accQueryId_ = r.queryId;
        accQueryBal_ = r.bal;
        accQueryNonce_ = r.nonce;
        accQueryLastXferDest_ = r.lastXferDest;
        accQueryLastXferAmount_ = r.lastXferAmount;
        accQueryLastXferTime_ = r.lastXferTime;
        accQueryAliasId_ = r.aliasId;
        accQueryKeyTail_ = r.keyTail;
      });
      break;

    case CES_QUERY_NONCE_RESULT:
      handleSigned(CesQueryNonceResult{}, "nonce", nonceGen_, [&](auto& r) {
        std::lock_guard<std::mutex> lk(nonceMutex_);
        nonceResult_ = r;
      });
      break;

    case CES_UNSIGNED_QUERY_SOLUTION_RESULT:
      handleUnsigned(CesUnsignedQuerySolutionResult{}, solQueryGen_,
                     [&](auto& r) {
        solQueryHash_ = r.querySolution;
        solQueryCode_ = r.queryResult;
      });
      break;

    case CES_PROVE_WORK_RESULT:
      handleSigned(CesProveWorkResult{}, "prove work", proveWorkGen_,
                   [&](auto& r) {
        proveWorkSolHash_ = r.solution;
        proveWorkBeneficiary_ = r.beneficiary;
        proveWorkCreditAmount_ = r.creditAmount;
        proveWorkServerTimeSecsEpoch_ = r.serverTime;
      });
      break;

    case CES_CREATE_ASSET_RESULT:
      handleSigned(CesCreateAssetResult{}, "create asset", createAssetGen_,
                   [&](auto& r) {
        createAssetResultOriginId_ = r.ownerId;
        createAssetResultNonce_ = r.reqNonce;
        createAssetResultCode_ = r.rcode;
      });
      break;

    case CES_CREATE_ASSET_RANGE_RESULT:
      handleSigned(CesCreateAssetRangeResult{}, "create asset range",
                   createAssetRangeGen_, [&](auto& r) {
        createAssetRangeResultOriginId_ = r.ownerId;
        createAssetRangeResultNonce_ = r.reqNonce;
        createAssetRangeResultCode_ = r.rcode;
      });
      break;

    case CES_UPDATE_ASSET_RESULT:
      handleSigned(CesUpdateAssetResult{}, "update asset", updateAssetGen_,
                   [&](auto& r) {
        updateAssetResultOwnerId_ = r.ownerId;
        updateAssetResultNonce_ = r.reqNonce;
        updateAssetResultCode_ = r.rcode;
      });
      break;

    case CES_UPDATE_ASSET_META_RESULT:
      handleSigned(CesUpdateAssetMetaResult{}, "update asset meta",
                   updateAssetMetaGen_, [&](auto& r) {
        updateAssetMetaResultOwnerId_ = r.ownerId;
        updateAssetMetaResultNonce_ = r.reqNonce;
        updateAssetMetaResultCode_ = r.rcode;
      });
      break;

    case CES_SET_ASSET_OWNER_PAYS_RESULT:
      handleSigned(CesSetAssetOwnerPaysResult{}, "set asset owner-pays",
                   setAssetOwnerPaysGen_, [&](auto& r) {
        setAssetOwnerPaysResultOwnerId_ = r.ownerId;
        setAssetOwnerPaysResultNonce_ = r.reqNonce;
        setAssetOwnerPaysResultCode_ = r.rcode;
      });
      break;

    case CES_UPDATE_ASSET_FAST_RESULT:
      handleSigned(CesUpdateAssetFastResult{}, "update asset fast",
                   updateAssetFastGen_, [&](auto& r) {
        updateAssetFastResultOwnerId_ = r.ownerId;
        updateAssetFastResultNonce_ = r.reqNonce;
        updateAssetFastResultCode_ = r.rcode;
      });
      break;

    case CES_FUND_ASSET_RESULT:
      handleSigned(CesFundAssetResult{}, "fund asset", fundAssetGen_,
                   [&](auto& r) {
        fundAssetResultOriginId_ = r.originId;
        fundAssetResultNonce_ = r.reqNonce;
        fundAssetResultCode_ = r.rcode;
      });
      break;

    case CES_BUY_ASSET_RESULT:
      handleSigned(CesBuyAssetResult{}, "buy asset", buyAssetGen_,
                   [&](auto& r) {
        buyAssetResultOriginId_ = r.originId;
        buyAssetResultNonce_ = r.reqNonce;
        buyAssetResultCode_ = r.rcode;
      });
      break;

    case CES_GIVE_ASSET_RESULT:
      handleSigned(CesGiveAssetResult{}, "give asset", giveAssetGen_,
                   [&](auto& r) {
        giveAssetResultOwnerId_ = r.ownerId;
        giveAssetResultNonce_ = r.reqNonce;
        giveAssetResultCode_ = r.rcode;
      });
      break;

    case CES_RUN_ASSET_RESULT:
      handleSigned(CesRunAssetResult{}, "run asset", runAssetGen_,
                   [&](auto& r) {
        runAssetResultOriginId_ = r.originId;
        runAssetResultNonce_ = r.reqNonce;
        runAssetResultCode_ = r.rcode;
        runAssetResultVmError_ = r.vmError;
        runAssetResultBudgetUsed_ = r.budgetUsed;
        runAssetResultAllowanceUsed_ = r.allowanceUsed;
        runAssetResultOutput_ = std::move(r.output);
      });
      break;

    case CES_RUN_ALIAS_RESULT:
      handleSigned(CesRunAliasResult{}, "run alias", runAliasGen_,
                   [&](auto& r) {
        runAliasResultOriginId_ = r.originId;
        runAliasResultNonce_ = r.reqNonce;
        runAliasResultCode_ = r.rcode;
        runAliasResultVmError_ = r.vmError;
        runAliasResultBudgetUsed_ = r.budgetUsed;
        runAliasResultAllowanceUsed_ = r.allowanceUsed;
        runAliasResultOutput_ = std::move(r.output);
      });
      break;

    case CES_GOSSIP_RESULT:
      handleSigned(CesGossipResult{}, "gossip", gossipGen_, [&](auto& r) {
        gossipResultCode_ = r.rcode;
        gossipResultOriginId_ = r.originId;
      });
      break;

    case CES_QUERY_ASSET_RESULT:
      handleSigned(CesQueryAssetResult{}, "asset query", assetQueryGen_,
                   [&](auto& r) {
        assetQueryOriginId_ = r.originId;
        assetQueryReqNonce_ = r.reqNonce;
        assetQueryResultCode_ = r.rcode;
        assetQueryAssets_ = r.assets;
      });
      break;

    case CES_UNSIGNED_QUERY_ASSET_RESULT:
      handleUnsigned(CesUnsignedQueryAssetResult{}, assetUnsignedQueryGen_,
                     [&](auto& r) {
        assetUnsignedQueryId_ = r.assetId;
        assetUnsignedQueryOwner_ = r.ownerId;
        assetUnsignedQueryContent_ = r.content;
        assetUnsignedQueryBalance_ = r.balance;
        assetUnsignedQueryPrice_ = r.price;
      });
      break;

    case CES_QUERY_PEER_INFO_RESULT:
      handleUnsigned(CesUnsignedQueryPeerInfoResult{}, peerQueryGen_,
                     [&](auto& r) {
        peerQueryIndex_ = r.index;
        peerQueryCount_ = r.peerCount;
        peerQueryFound_ = r.found;
        peerQueryPubkey_ = r.pubkey;
        peerQueryAddress_ = r.address;
      });
      break;

    case CES_QUERY_SERVER_INFO_RESULT:
      handleSigned(CesQueryServerInfoResult{}, "server info ext",
                   serverInfoExtGen_, [&](auto& r) {
        serverInfoExtOriginId_ = r.originId;
        serverInfoExtReqNonce_ = r.reqNonce;
        serverInfoExtResultCode_ = r.rcode;
        serverInfoExtEntries_ = std::move(r.entries);
      });
      break;

    case CES_QUERY_BUILTIN_INFO_RESULT:
      handleSigned(CesQueryBuiltinInfoResult{}, "builtin info",
                   builtinInfoGen_, [&](auto& r) {
        builtinInfoOriginId_ = r.originId;
        builtinInfoReqNonce_ = r.reqNonce;
        builtinInfoResultCode_ = r.rcode;
        builtinInfoEntries_ = std::move(r.entries);
      });
      break;

    default:
      LOGTRACE << "incomingMessage unknown message" << VAR(code);
      throw std::runtime_error("Unknown message code");
    }
  } catch (const std::exception& e) {
    LOGTRACE << "incomingMessage parse error: " << e.what();
  }
}

bool CesClient::ensureServerTicket() {
  if ((serverTicket_ == 0) ||
      (minx::getSecsSinceEpoch() >
       serverTicketLastTime_ + CES_SERVER_TICKET_REFRESH_SECS)) {
    if (!getInfo()) {
      LOGTRACE << "ensureServerTicket can't refresh ticket";
      return false;
    }
  }
  return true;
}

} // namespace ces