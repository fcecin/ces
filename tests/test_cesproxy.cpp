/**
 * E2E tests for cesproxy — CES-aware TCP-to-UDP MINX proxy.
 *
 * Starts a CES server + CesProxy in-process, then connects TCP clients
 * and verifies that valid CES messages are forwarded and invalid ones
 * are dropped.
 */

#include "test_common.h"
#include "test_e2e_common.h"

#include <ces/cesproxy.h>
#include <ces/buffer.h>

#include <boost/asio.hpp>
#include <boost/endian/conversion.hpp>

#include <poll.h>

namespace asio = boost::asio;
using tcp = asio::ip::tcp;

// =============================================================================
// TCP test client — speaks length-prefixed MINX over TCP
// =============================================================================

class TcpTestClient {
public:
  TcpTestClient(asio::io_context& io) : sock_(io) {}

  void connect(uint16_t port) {
    sock_.connect(
      tcp::endpoint(asio::ip::make_address("127.0.0.1"), port));
  }

  void sendRaw(const uint8_t* data, size_t len) {
    uint8_t header[2];
    ces::Buffer::poke<uint16_t>(header, static_cast<uint16_t>(len));
    asio::write(sock_, asio::buffer(header, 2));
    asio::write(sock_, asio::buffer(data, len));
  }

  void sendGetInfo(uint64_t gpassword) {
    ces::Bytes buf;
    buf.push_back(minx::MINX_GET_INFO);
    buf.push_back(0); // version
    ces::Buffer::put<uint64_t>(buf, gpassword);
    sendRaw(buf.data(), buf.size());
  }

  void sendMessage(uint64_t gpassword, uint64_t spassword,
                   const ces::Bytes& payload) {
    ces::Bytes buf;
    buf.push_back(minx::MINX_MESSAGE);
    buf.push_back(0); // version
    ces::Buffer::put<uint64_t>(buf, gpassword);
    ces::Buffer::put<uint64_t>(buf, spassword);
    buf.insert(buf.end(), payload.begin(), payload.end());
    sendRaw(buf.data(), buf.size());
  }

  ces::Bytes recvMsg(int timeoutMs = 5000) {
    // Set a timeout via socket option
    struct timeval tv;
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;
    setsockopt(sock_.native_handle(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    uint8_t header[2];
    boost::system::error_code ec;
    asio::read(sock_, asio::buffer(header, 2), ec);
    if (ec)
      return {};
    uint16_t len = ces::Buffer::peek<uint16_t>(header);
    ces::Bytes buf(len);
    asio::read(sock_, asio::buffer(buf), ec);
    if (ec)
      return {};
    return buf;
  }

  bool hasData() { return sock_.available() > 0; }

  void close() {
    boost::system::error_code ec;
    sock_.shutdown(tcp::socket::shutdown_both, ec);
    sock_.close(ec);
  }

  // True when the proxy closes this connection and sends nothing before that.
  bool closedByProxy() {
    pollfd p{sock_.native_handle(), POLLIN, 0};
    const auto limit = std::chrono::milliseconds(kTestWaitLimit).count();
    if (::poll(&p, 1, static_cast<int>(limit)) <= 0) return false;
    uint8_t byte = 0;
    boost::system::error_code ec;
    sock_.read_some(asio::buffer(&byte, 1), ec);
    return static_cast<bool>(ec);
  }

private:
  tcp::socket sock_;
};

// =============================================================================
// Parse an INFO response from raw bytes
// =============================================================================

struct ParsedInfo {
  uint8_t version = 0;
  uint64_t gpassword = 0; // ticket from proxy
  uint64_t spassword = 0;
  minx::Hash skey{};
  uint8_t difficulty = 0;
};

static ParsedInfo parseInfo(const ces::Bytes& raw) {
  BOOST_REQUIRE(raw.size() >= 1 + 1 + 8 + 8 + 32 + 1);
  BOOST_REQUIRE_EQUAL(raw[0], minx::MINX_INFO);
  ParsedInfo info;
  size_t off = 1;
  info.version = raw[off++];
  info.gpassword = ces::Buffer::peek<uint64_t>(&raw[off]); off += 8;
  info.spassword = ces::Buffer::peek<uint64_t>(&raw[off]); off += 8;
  std::memcpy(info.skey.data(), &raw[off], 32);
  off += 32;
  info.difficulty = raw[off];
  return info;
}

// =============================================================================
// Fixture: CES server + CesProxy
// =============================================================================

struct ProxyFixture {
  std::unique_ptr<CesServer> server;
  std::unique_ptr<CesProxy> proxy;
  fs::path tempDir;
  uint16_t serverPort = 0;
  uint16_t proxyPort = 0;

  // Funded key for signed operations
  KeyPair fundedKey;

  ProxyFixture() {
    blog::init();
    blog::set_level(blog::fatal);

    tempDir = makeUniqueTempDir("cesproxy_test");

    // Start CES server
    minx::Hash serverPriv;
    serverPriv.fill(0xEE);
    CesConfig cfg =
      makeTestConfig(tempDir, serverPriv, std::numeric_limits<uint64_t>::max());
    server = std::make_unique<CesServer>(cfg);
    serverPort = server->start(0);
    BOOST_REQUIRE(serverPort > 0);

    // Fund the test key
    server->_brr(fundedKey.getPublicKeyAsHash(), 10'000'000'000LL);
    server->_drainLogic();

    // Start CesProxy (owns its own io_context and thread)
    tcp::endpoint listenEp(asio::ip::make_address("127.0.0.1"), 0);
    boost::asio::ip::udp::endpoint upstreamEp(
      boost::asio::ip::address_v6::loopback(), serverPort);

    minx::MinxProxyConfig proxyCfg;
    proxyCfg.numChannels = 4;
    proxyCfg.channelTimeout = std::chrono::seconds(5);
    proxyCfg.sweepInterval = std::chrono::seconds(1);

    proxy = std::make_unique<CesProxy>(listenEp, upstreamEp, proxyCfg);
    proxyPort = proxy->port();
    BOOST_REQUIRE(proxyPort > 0);

    // Wait for the ticket of each channel, so no handshake is on the way after this.
    const bool ready = waitUntil([&] {
      return proxy->readyChannelCount() == proxyCfg.numChannels &&
             proxy->hasCachedInfo();
    });
    BOOST_REQUIRE_MESSAGE(ready, "Proxy failed to get its tickets from the server");
  }

  ~ProxyFixture() {
    if (proxy)
      proxy->stop();
    proxy.reset();
    if (server)
      server->stop();
    boost::system::error_code ec;
    fs::remove_all(tempDir, ec);
  }
};

// =============================================================================
// Tests
// =============================================================================

BOOST_FIXTURE_TEST_SUITE(CesProxyTests, ProxyFixture)

// ---------------------------------------------------------------------------
// Test 1: GET_INFO through proxy returns valid INFO
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(GetInfoThroughProxy) {
  asio::io_context io;
  TcpTestClient client(io);
  client.connect(proxyPort);

  client.sendGetInfo(0x1234);

  auto raw = client.recvMsg();
  BOOST_REQUIRE(!raw.empty());
  BOOST_CHECK_EQUAL(raw[0], minx::MINX_INFO);

  auto info = parseInfo(raw);
  BOOST_CHECK(info.gpassword != 0); // proxy gives us a ticket
  BOOST_CHECK(info.difficulty > 0);

  client.close();
}

// ---------------------------------------------------------------------------
// Test 2: Unsigned server info query through proxy
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(UnsignedServerInfoThroughProxy) {
  asio::io_context io;
  TcpTestClient client(io);
  client.connect(proxyPort);

  // Get INFO first to obtain ticket
  client.sendGetInfo(0xAAAA);
  auto infoRaw = client.recvMsg();
  BOOST_REQUIRE(!infoRaw.empty());
  auto info = parseInfo(infoRaw);
  BOOST_REQUIRE(info.gpassword != 0);

  // Build CES_UNSIGNED_QUERY_ACCOUNT payload
  ces::HashPrefix mapKey = ces::Account::getMapKey(fundedKey.getPublicKeyAsHash());
  ces::Bytes cesPayload;
  cesPayload.push_back(ces::CES_UNSIGNED_QUERY_ACCOUNT);
  cesPayload.insert(cesPayload.end(),
    reinterpret_cast<const uint8_t*>(&mapKey),
    reinterpret_cast<const uint8_t*>(&mapKey) + sizeof(mapKey));

  // Send as MINX_MESSAGE: gpassword=fresh, spassword=our ticket
  client.sendMessage(0xBBBB, info.gpassword, cesPayload);

  auto resp = client.recvMsg();
  BOOST_REQUIRE(!resp.empty());
  BOOST_CHECK_EQUAL(resp[0], minx::MINX_MESSAGE);

  // Parse MINX_MESSAGE envelope: type(1) + version(1) + gpassword(8) +
  // spassword(8) + data
  BOOST_REQUIRE(resp.size() >= 18);
  // CES response starts at offset 18
  size_t cesOff = 18;
  BOOST_REQUIRE(resp.size() > cesOff);
  uint8_t respOpCode = resp[cesOff];
  BOOST_CHECK_EQUAL(respOpCode, ces::CES_UNSIGNED_QUERY_ACCOUNT_RESULT);

  // Response should contain account data after opcode
  BOOST_REQUIRE(resp.size() > cesOff + 1);

  client.close();
}

// ---------------------------------------------------------------------------
// Test 3: Signed transfer through proxy
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(SignedTransferThroughProxy) {
  asio::io_context io;
  TcpTestClient client(io);
  client.connect(proxyPort);

  // Get INFO / ticket
  client.sendGetInfo(0xCCCC);
  auto infoRaw = client.recvMsg();
  BOOST_REQUIRE(!infoRaw.empty());
  auto info = parseInfo(infoRaw);

  // Build a signed CES_TRANSFER message
  ces::KeyPair destKey;
  ces::CesTransfer req;
  req.originId = fundedKey.getPublicKeyAsHash();
  req.serverId = ces::Account::getMapKey(info.skey);
  req.reqNonce = 1;
  req.destKey = destKey.getPublicKeyAsHash();
  req.amount = 1000;
  auto cesBytes = req.toBytes(fundedKey);

  ces::Bytes payload(cesBytes.begin(), cesBytes.end());
  client.sendMessage(0xDDDD, info.gpassword, payload);

  auto resp = client.recvMsg();
  BOOST_REQUIRE(!resp.empty());
  BOOST_CHECK_EQUAL(resp[0], minx::MINX_MESSAGE);

  // Parse CES response
  BOOST_REQUIRE(resp.size() > 18);
  uint8_t respOpCode = resp[18];
  BOOST_CHECK_EQUAL(respOpCode, ces::CES_TRANSFER_RESULT);

  client.close();
}

// ---------------------------------------------------------------------------
// Test 4: Bad signature gets dropped (no response)
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(BadSignatureDropped) {
  asio::io_context io;
  TcpTestClient client(io);
  client.connect(proxyPort);

  // Get ticket
  client.sendGetInfo(0xEEEE);
  auto infoRaw = client.recvMsg();
  BOOST_REQUIRE(!infoRaw.empty());
  auto info = parseInfo(infoRaw);

  // Build a CES_TRANSFER but sign with wrong key
  ces::KeyPair wrongKey;
  ces::CesTransfer req;
  req.originId = fundedKey.getPublicKeyAsHash(); // claim to be fundedKey
  req.serverId = ces::Account::getMapKey(info.skey);
  req.reqNonce = 0;
  req.destKey = wrongKey.getPublicKeyAsHash();
  req.amount = 1000;
  auto cesBytes = req.toBytes(wrongKey); // signed with WRONG key

  ces::Bytes payload(cesBytes.begin(), cesBytes.end());
  client.sendMessage(0xFFFF, info.gpassword, payload);

  // The proxy drops this and closes the connection. A proxy that forwards it does not:
  // the server gives no answer to a bad signature.
  BOOST_CHECK(client.closedByProxy());

  client.close();
}

// ---------------------------------------------------------------------------
// Test 5: Unknown opcode gets dropped
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(UnknownOpcodeDropped) {
  asio::io_context io;
  TcpTestClient client(io);
  client.connect(proxyPort);

  // Get ticket
  client.sendGetInfo(0x1111);
  auto infoRaw = client.recvMsg();
  BOOST_REQUIRE(!infoRaw.empty());
  auto info = parseInfo(infoRaw);

  // Send garbage CES opcode 0xFF
  ces::Bytes payload;
  payload.push_back(0xFF);
  payload.resize(64, 0x42); // pad with garbage

  client.sendMessage(0x2222, info.gpassword, payload);

  BOOST_CHECK(client.closedByProxy());

  client.close();
}

// ---------------------------------------------------------------------------
// Test 6: Multiple clients can query concurrently
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(MultipleClientsConcurrent) {
  constexpr int NUM_CLIENTS = 4;
  asio::io_context io;
  std::vector<std::unique_ptr<TcpTestClient>> clients;

  // Connect all clients and request INFO
  for (int i = 0; i < NUM_CLIENTS; ++i) {
    auto c = std::make_unique<TcpTestClient>(io);
    c->connect(proxyPort);
    c->sendGetInfo(0x5000 + i);
    clients.push_back(std::move(c));
  }

  // All should get valid INFO responses
  for (int i = 0; i < NUM_CLIENTS; ++i) {
    auto raw = clients[i]->recvMsg();
    BOOST_REQUIRE_MESSAGE(!raw.empty(),
                          "Client " << i << " got no INFO response");
    BOOST_CHECK_EQUAL(raw[0], minx::MINX_INFO);
    auto info = parseInfo(raw);
    BOOST_CHECK(info.gpassword != 0);
  }

  for (auto& c : clients)
    c->close();
}

// ---------------------------------------------------------------------------
// Test 7: Unsigned account query through proxy
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(UnsignedAccountQueryThroughProxy) {
  asio::io_context io;
  TcpTestClient client(io);
  client.connect(proxyPort);

  // Get ticket
  client.sendGetInfo(0x7777);
  auto infoRaw = client.recvMsg();
  BOOST_REQUIRE(!infoRaw.empty());
  auto info = parseInfo(infoRaw);

  // Build CES_UNSIGNED_QUERY_ACCOUNT payload
  // Fields: accountMapKey (HashPrefix = 8 bytes)
  ces::HashPrefix mapKey = Account::getMapKey(fundedKey.getPublicKeyAsHash());
  ces::Bytes cesPayload;
  cesPayload.push_back(ces::CES_UNSIGNED_QUERY_ACCOUNT);
  cesPayload.insert(cesPayload.end(), reinterpret_cast<const uint8_t*>(&mapKey),
                    reinterpret_cast<const uint8_t*>(&mapKey) + sizeof(mapKey));

  client.sendMessage(0x8888, info.gpassword, cesPayload);

  auto resp = client.recvMsg();
  BOOST_REQUIRE(!resp.empty());
  BOOST_CHECK_EQUAL(resp[0], minx::MINX_MESSAGE);
  BOOST_REQUIRE(resp.size() > 18);
  BOOST_CHECK_EQUAL(resp[18], ces::CES_UNSIGNED_QUERY_ACCOUNT_RESULT);
  // The whole answer comes, also the key of the account at its end.
  ces::CesUnsignedQueryAccountResult res;
  res.fromBytes(minx::Bytes(resp.begin() + 18, resp.end()));
  BOOST_CHECK(ces::getHash(mapKey, res.keyTail) == fundedKey.getPublicKeyAsHash());

  client.close();
}

// ---------------------------------------------------------------------------
// Test 8: Multiple sequential operations on one connection
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(SequentialOperationsOneConnection) {
  asio::io_context io;
  TcpTestClient client(io);
  client.connect(proxyPort);

  // Get initial ticket
  client.sendGetInfo(0xA000);
  auto infoRaw = client.recvMsg();
  BOOST_REQUIRE(!infoRaw.empty());
  auto info = parseInfo(infoRaw);

  // Do 5 unsigned account queries in a row on the same connection
  for (int i = 0; i < 5; ++i) {
    ces::HashPrefix mk = ces::Account::getMapKey(fundedKey.getPublicKeyAsHash());
    ces::Bytes cesPayload;
    cesPayload.push_back(ces::CES_UNSIGNED_QUERY_ACCOUNT);
    cesPayload.insert(cesPayload.end(),
      reinterpret_cast<const uint8_t*>(&mk),
      reinterpret_cast<const uint8_t*>(&mk) + sizeof(mk));

    client.sendMessage(0xA100 + i, info.gpassword, cesPayload);

    auto resp = client.recvMsg();
    BOOST_REQUIRE_MESSAGE(!resp.empty(), "No response on iteration " << i);
    BOOST_CHECK_EQUAL(resp[0], minx::MINX_MESSAGE);
    BOOST_REQUIRE(resp.size() > 18);
    BOOST_CHECK_EQUAL(resp[18], ces::CES_UNSIGNED_QUERY_ACCOUNT_RESULT);

    // Extract new ticket from the response envelope for next request
    BOOST_REQUIRE(resp.size() >= 10);
    info.gpassword = ces::Buffer::peek<uint64_t>(&resp[2]);
  }

  client.close();
}

// ---------------------------------------------------------------------------
// Test 9: Truncated message gets dropped
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(TruncatedMessageDropped) {
  asio::io_context io;
  TcpTestClient client(io);
  client.connect(proxyPort);

  // Get ticket
  client.sendGetInfo(0xB000);
  auto infoRaw = client.recvMsg();
  BOOST_REQUIRE(!infoRaw.empty());
  auto info = parseInfo(infoRaw);

  // Send a CES_TRANSFER opcode but truncated (no fields after opcode)
  ces::Bytes payload;
  payload.push_back(ces::CES_TRANSFER);
  // Only 1 byte — way too short for a transfer message

  client.sendMessage(0xB001, info.gpassword, payload);

  BOOST_CHECK(client.closedByProxy());

  client.close();
}

// ---------------------------------------------------------------------------
// Test 10: Empty CES payload gets dropped
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(EmptyPayloadDropped) {
  asio::io_context io;
  TcpTestClient client(io);
  client.connect(proxyPort);

  client.sendGetInfo(0xC000);
  auto infoRaw = client.recvMsg();
  BOOST_REQUIRE(!infoRaw.empty());
  auto info = parseInfo(infoRaw);

  // Send MINX_MESSAGE with empty CES payload
  ces::Bytes emptyPayload;
  client.sendMessage(0xC001, info.gpassword, emptyPayload);

  BOOST_CHECK(client.closedByProxy());

  client.close();
}

// ---------------------------------------------------------------------------
// Test 11: Signed asset create through proxy
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(SignedAssetCreateThroughProxy) {
  asio::io_context io;
  TcpTestClient client(io);
  client.connect(proxyPort);

  client.sendGetInfo(0xD000);
  auto infoRaw = client.recvMsg();
  BOOST_REQUIRE(!infoRaw.empty());
  auto info = parseInfo(infoRaw);

  // Build a signed CES_CREATE_ASSET message
  ces::AssetData content;
  content.fill(0x42);
  minx::Hash assetId = makeHash("PROXY_ASSET");

  ces::CesCreateAsset req;
  req.ownerId = fundedKey.getPublicKeyAsHash();
  req.serverId = ces::Account::getMapKey(info.skey);
  req.assetId = assetId;
  req.content = content;
  req.amount = 10; // 10 days
  req.reqNonce = 1;
  req.price = 0;
  auto cesBytes = req.toBytes(fundedKey);

  ces::Bytes payload(cesBytes.begin(), cesBytes.end());
  client.sendMessage(0xD001, info.gpassword, payload);

  auto resp = client.recvMsg();
  BOOST_REQUIRE(!resp.empty());
  BOOST_CHECK_EQUAL(resp[0], minx::MINX_MESSAGE);
  BOOST_REQUIRE(resp.size() > 18);
  BOOST_CHECK_EQUAL(resp[18], ces::CES_CREATE_ASSET_RESULT);

  client.close();
}

// ---------------------------------------------------------------------------
// Test 12: Many concurrent clients doing real operations
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(ManyConcurrentClients) {
  constexpr int NUM_CLIENTS = 20;
  asio::io_context io;
  std::vector<std::unique_ptr<TcpTestClient>> clients;
  std::vector<ParsedInfo> infos;

  // Connect all clients and get tickets
  for (int i = 0; i < NUM_CLIENTS; ++i) {
    auto c = std::make_unique<TcpTestClient>(io);
    c->connect(proxyPort);
    c->sendGetInfo(0xE000 + i);
    clients.push_back(std::move(c));
  }

  for (int i = 0; i < NUM_CLIENTS; ++i) {
    auto raw = clients[i]->recvMsg();
    BOOST_REQUIRE_MESSAGE(!raw.empty(),
                          "Client " << i << " got no INFO response");
    infos.push_back(parseInfo(raw));
  }

  // All clients send unsigned account query simultaneously
  for (int i = 0; i < NUM_CLIENTS; ++i) {
    ces::HashPrefix mk = ces::Account::getMapKey(fundedKey.getPublicKeyAsHash());
    ces::Bytes cesPayload;
    cesPayload.push_back(ces::CES_UNSIGNED_QUERY_ACCOUNT);
    cesPayload.insert(cesPayload.end(),
      reinterpret_cast<const uint8_t*>(&mk),
      reinterpret_cast<const uint8_t*>(&mk) + sizeof(mk));
    clients[i]->sendMessage(0xF000 + i, infos[i].gpassword, cesPayload);
  }

  // All should get valid responses
  int successCount = 0;
  for (int i = 0; i < NUM_CLIENTS; ++i) {
    auto resp = clients[i]->recvMsg();
    if (!resp.empty() && resp[0] == minx::MINX_MESSAGE &&
        resp.size() > 18 &&
        resp[18] == ces::CES_UNSIGNED_QUERY_ACCOUNT_RESULT) {
      successCount++;
    }
  }
  // Allow some to fail due to channel contention, but most should succeed
  BOOST_CHECK_GE(successCount, NUM_CLIENTS / 2);

  for (auto& c : clients)
    c->close();
}

// ---------------------------------------------------------------------------
// Test 13: Signed query account through proxy
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(SignedQueryAccountThroughProxy) {
  asio::io_context io;
  TcpTestClient client(io);
  client.connect(proxyPort);

  client.sendGetInfo(0x1300);
  auto infoRaw = client.recvMsg();
  BOOST_REQUIRE(!infoRaw.empty());
  auto info = parseInfo(infoRaw);

  // Build signed CES_QUERY_ACCOUNT
  ces::CesQueryAccount req;
  req.originId = fundedKey.getPublicKeyAsHash();
  req.serverId = ces::Account::getMapKey(info.skey);
  req.reqNonce = 1;
  req.queryId = Account::getMapKey(fundedKey.getPublicKeyAsHash());
  req.items = 0;
  auto cesBytes = req.toBytes(fundedKey);

  ces::Bytes payload(cesBytes.begin(), cesBytes.end());
  client.sendMessage(0x1301, info.gpassword, payload);

  auto resp = client.recvMsg();
  BOOST_REQUIRE(!resp.empty());
  BOOST_CHECK_EQUAL(resp[0], minx::MINX_MESSAGE);
  BOOST_REQUIRE(resp.size() > 18);
  BOOST_CHECK_EQUAL(resp[18], ces::CES_QUERY_ACCOUNT_RESULT);

  client.close();
}

// ---------------------------------------------------------------------------
// keyname + gossip opcodes were missing from the filter switch (hit default ->
// dropped). The proxy must validate + forward them like every other CES op.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(UnsignedQueryKeyNameThroughProxy) {
  asio::io_context io;
  TcpTestClient client(io);
  client.connect(proxyPort);

  client.sendGetInfo(0x9111);
  auto infoRaw = client.recvMsg();
  BOOST_REQUIRE(!infoRaw.empty());
  auto info = parseInfo(infoRaw);

  ces::CesQueryKeyName req;
  req.key = fundedKey.getPublicKeyAsHash();
  auto cesBytes = req.toBytes();
  ces::Bytes payload(cesBytes.begin(), cesBytes.end());
  client.sendMessage(0x9222, info.gpassword, payload);

  auto resp = client.recvMsg();
  BOOST_REQUIRE(!resp.empty());
  BOOST_CHECK_EQUAL(resp[0], minx::MINX_MESSAGE);
  BOOST_REQUIRE(resp.size() > 18);
  BOOST_CHECK_EQUAL(resp[18], ces::CES_QUERY_KEYNAME_RESULT);

  client.close();
}

BOOST_AUTO_TEST_CASE(SignedGossipThroughProxy) {
  asio::io_context io;
  TcpTestClient client(io);
  client.connect(proxyPort);

  client.sendGetInfo(0x9333);
  auto infoRaw = client.recvMsg();
  BOOST_REQUIRE(!infoRaw.empty());
  auto info = parseInfo(infoRaw);

  // Mirror CesClient::gossip: NONCELESS, time-stamped, deduped by msgId.
  ces::CesGossip req;
  req.originId = fundedKey.getPublicKeyAsHash();
  req.serverId = ces::Account::getMapKey(info.skey);
  req.reqNonce = ces::CES_NONCELESS;
  req.authorId = fundedKey.getPublicKeyAsHash();
  req.msgId    = fundedKey.getPublicKeyAsHash();  // any fresh id (dedup empty on a fresh server)
  req.dest     = ces::Hash{};                     // all-zero = broadcast
  req.budget   = 1000;
  req.time     = ces::getMicrosSinceEpoch();
  req.msg      = ces::Bytes{'h', 'i'};
  auto cesBytes = req.toBytes(fundedKey);
  ces::Bytes payload(cesBytes.begin(), cesBytes.end());
  client.sendMessage(0x9444, info.gpassword, payload);

  auto resp = client.recvMsg();
  BOOST_REQUIRE(!resp.empty());
  BOOST_CHECK_EQUAL(resp[0], minx::MINX_MESSAGE);
  BOOST_REQUIRE(resp.size() > 18);
  BOOST_CHECK_EQUAL(resp[18], ces::CES_GOSSIP_RESULT);

  client.close();
}

// A client that loses the next `lose` answers to its transfers on the way.
struct LossyClient : CesClient {
  using CesClient::CesClient;
  std::atomic<int> lose{0};
  void incomingMessage(const minx::SockAddr& addr,
                       const minx::MinxMessage& msg) override {
    if (lose > 0 && !msg.data.empty() &&
        static_cast<uint8_t>(msg.data[0]) == ces::CES_TRANSFER_RESULT) {
      --lose;
      return;
    }
    CesClient::incomingMessage(addr, msg);
  }
};

// The server does the first copy of a payment, and its answer comes too late for the
// client. So the client sends a second copy, and the server refuses it. The client must
// not call the payment refused.
BOOST_AUTO_TEST_CASE(ALaterCopyDoesNotMakeAPaymentLookRefused) {
  const KeyPair shop;
  const minx::Hash to = shop.getPublicKeyAsHash();
  server->_brr(to, 1'000'000);
  server->_drainLogic();
  const int64_t before = server->_l2ProgramAccountBalanceSync(to);

  LossyClient client(tcp::endpoint(asio::ip::make_address("127.0.0.1"), proxyPort),
                     /*useDataset=*/false);
  BOOST_REQUIRE(client.start(0));
  client.setKey(fundedKey);
  client.setTries(500);   // a slow machine must not use them up
  client.setRetryIntervalMs(20);
  BOOST_REQUIRE(client.connect());

  int64_t left = 0;
  client.lose = 1;
  const uint8_t rc = client.transfer(to, 5000, left);
  BOOST_CHECK_EQUAL(client.lose.load(), 0);
  BOOST_CHECK_MESSAGE(rc == CES_OK || rc == CES_ERROR_TIMEOUT, errorString(rc));
  server->_drainLogic();
  BOOST_CHECK_EQUAL(server->_l2ProgramAccountBalanceSync(to), before + 5000);

  // When the answer to a refused payment is lost, the server has its number and says
  // no more. So the client does not know the outcome.
  client.lose = 1;
  CES_CHECK_RC_EQ(client.transfer(to, 90'000'000'000, left), CES_ERROR_TIMEOUT);
  BOOST_CHECK_EQUAL(client.lose.load(), 0);
  // An answer that arrives keeps its code.
  CES_CHECK_RC_EQ(client.transfer(to, 90'000'000'000, left),
                  CES_ERROR_INSUFFICIENT_BALANCE);
  client.stop();
}

// The alias, range, owner-pays, paid name and peer operations go through the proxy too.
// An operation that is missing in the filter ends the connection of the client.
BOOST_AUTO_TEST_CASE(AliasRangeAndPeerOpsThroughProxy) {
  // Sends one CES message on its own connection. Gives the opcode of the reply.
  const auto ask = [&](const minx::Bytes& body) -> int {
    asio::io_context io;
    TcpTestClient client(io);
    client.connect(proxyPort);
    client.sendGetInfo(0x7001);
    auto raw = client.recvMsg();
    if (raw.empty()) return -1;
    auto info = parseInfo(raw);
    client.sendMessage(0x7002, info.gpassword, ces::Bytes(body.begin(), body.end()));
    auto resp = client.recvMsg();
    client.close();
    return resp.size() > 18 ? int(resp[18]) : -1;
  };
  const minx::Hash me = fundedKey.getPublicKeyAsHash();
  const HashPrefix srv = Account::getMapKey(server->_serverKeyPair().getPublicKeyAsHash());
  const auto next = [&] {
    server->_drainLogic();
    return server->_nonceOf(me) + 1;
  };

  ces::CesSetAlias set;
  set.originId = me;
  set.serverId = srv;
  set.reqNonce = next();
  set.aliasId = 0;
  set.offset = ces::ALIAS_OFF_CONTENT;
  set.bytes = ces::Bytes(1, 'x');
  BOOST_CHECK_EQUAL(ask(set.toBytes(fundedKey)), int(ces::CES_SET_ALIAS_RESULT));

  ces::CesQueryAlias read{1, 0, 4};
  BOOST_CHECK_EQUAL(ask(read.toBytes()), int(ces::CES_QUERY_ALIAS_RESULT));

  ces::CesRunAlias run;
  run.originId = me;
  run.serverId = srv;
  run.reqNonce = next();
  run.aliasId = 1;
  run.budget = 1'000'000;
  BOOST_CHECK_EQUAL(ask(run.toBytes(fundedKey)), int(ces::CES_RUN_ALIAS_RESULT));

  ces::CesDeleteAlias del;
  del.originId = me;
  del.serverId = srv;
  del.reqNonce = next();
  BOOST_CHECK_EQUAL(ask(del.toBytes(fundedKey)), int(ces::CES_DELETE_ALIAS_RESULT));

  ces::CesCreateAssetRange range;
  range.ownerId = me;
  range.serverId = srv;
  range.reqNonce = next();
  range.firstKey = makeHash("PROXY_RANGE");
  range.count = 2;
  range.days = 5;
  BOOST_CHECK_EQUAL(ask(range.toBytes(fundedKey)), int(ces::CES_CREATE_ASSET_RANGE_RESULT));

  ces::CesSetAssetOwnerPays pays;
  pays.ownerId = me;
  pays.serverId = srv;
  pays.reqNonce = next();
  pays.assetId = makeHash("PROXY_RANGE");
  pays.ownerPays = 1;
  BOOST_CHECK_EQUAL(ask(pays.toBytes(fundedKey)), int(ces::CES_SET_ASSET_OWNER_PAYS_RESULT));

  ces::CesSignedQueryKeyNameByName name;
  name.originId = me;
  name.serverId = srv;
  name.reqNonce = next();
  name.name = ces::Bytes{'b', 'o', 'b'};
  BOOST_CHECK_EQUAL(ask(name.toBytes(fundedKey)),
                    int(ces::CES_SIGNED_QUERY_KEYNAME_BY_NAME_RESULT));

  ces::CesUnsignedQueryPeerInfo peer{0};
  BOOST_CHECK_EQUAL(ask(peer.toBytes()), int(ces::CES_QUERY_PEER_INFO_RESULT));

  ces::CesQueryNonce number{Account::getMapKey(me), 7};
  BOOST_CHECK_EQUAL(ask(number.toBytes()), int(ces::CES_QUERY_NONCE_RESULT));
}

// The proxy does not build the 2 GB dataset of RandomX to check a solution.
BOOST_AUTO_TEST_CASE(ProxyChecksSolutionsWithTheCacheOnly) {
  BOOST_CHECK(!cesProxyConfig().powFullDataset);
}

// A second proxy on the port of the fixture ends with a message and the code 1. It
// does not abort.
BOOST_AUTO_TEST_CASE(ATakenPortIsAnErrorAndNotACrash) {
  const auto r = ces::e2e::runShell(
    ces::e2e::findBinary("cesproxy") + " 127.0.0.1 " + std::to_string(serverPort) +
      " --listen 127.0.0.1 --listen-port " + std::to_string(proxyPort),
    /*timeoutSecs=*/20);
  BOOST_CHECK_EQUAL(r.exitCode, 1);
  ces::e2e::assertContains(r.out, "cesproxy: cannot start on 127.0.0.1:");
}

BOOST_AUTO_TEST_SUITE_END()
