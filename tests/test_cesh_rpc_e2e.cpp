// ===========================================================================
// `cesh rpc` end-to-end: one real cesh process that answers JSON lines, against
// an in-process server with files and compute.
// ===========================================================================

#define BOOST_TEST_DYN_LINK
#include "test_common.h"
#include "test_compute_wait.h"
#include "test_e2e_common.h"
#include "test_rent_age.h"
#include "disk_file.h"
#include "rpc/lua_http.h"

#include <ces/account.h>
#include <ces/buffer.h>
#include <ces/cesplex/session.h>
#include <ces/l2/compute_client.h>
#include <ces/l2/compute_handler.h>
#include <ces/l2/file_client.h>
#include <ces/l2/file_handler.h>
#include <ces/l2/ledger_txn.h>
#include <ces/l2/think_backend.h>
#include <ces/l2/think_handler.h>
#include <ces/ramfilestore.h>
#include <ces/server.h>
#include <ces/util/hex.h>
#include <ces/util/sync_call.h>

#include <boost/json.hpp>

#include <cryptopp/base64.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <fstream>
#include <future>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace ces;
namespace json = boost::json;

namespace {

std::string b64(const std::string& s) {
  std::string out;
  CryptoPP::StringSource(s, true,
    new CryptoPP::Base64Encoder(new CryptoPP::StringSink(out), false));
  return out;
}

std::string unb64(const std::string& s) {
  std::string out;
  CryptoPP::StringSource(s, true, new CryptoPP::Base64Decoder(new CryptoPP::StringSink(out)));
  return out;
}

std::string str(const json::object& o, const char* k) {
  return json::value_to<std::string>(o.at(k));
}

int64_t num(const json::object& o, const char* k) {
  return json::value_to<int64_t>(o.at(k));
}

// The cesh process. stderr goes to a file, and stdout must be JSON lines only.
class RpcProcess {
public:
  RpcProcess(const std::string& ceshBin, const fs::path& home) : home_(home) {
    int in[2], out[2];
    BOOST_REQUIRE_EQUAL(::pipe(in), 0);
    BOOST_REQUIRE_EQUAL(::pipe(out), 0);
    const std::string err = (home / "rpc.err").string();
    pid_ = ::fork();
    BOOST_REQUIRE_GE(pid_, 0);
    if (pid_ == 0) {
      ::dup2(in[0], 0);
      ::dup2(out[1], 1);
      const int e = ::open(err.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0600);
      ::dup2(e, 2);
      for (int fd = 3; fd < 256; ++fd) ::close(fd);
      // A default wallet that rpc must not use.
      ::setenv("HOME", home.c_str(), 1);
      ::unsetenv("CESH_WALLET");
      ::unsetenv("CESH_SERVER");
      ::execl(ceshBin.c_str(), ceshBin.c_str(), "--log", "info", "rpc", nullptr);
      ::_exit(127);
    }
    ::close(in[0]);
    ::close(out[1]);
    in_ = in[1];
    out_ = out[0];
  }
  ~RpcProcess() {
    if (in_ >= 0) ::close(in_);
    if (pid_ > 0) { ::kill(pid_, SIGKILL); ::waitpid(pid_, nullptr, 0); }
    ::close(out_);
  }

  void send(const std::string& line) {
    const std::string s = line + "\n";
    for (size_t at = 0; at < s.size();) {
      const ssize_t n = ::write(in_, s.data() + at, s.size() - at);
      BOOST_REQUIRE_GT(n, 0);
      at += static_cast<size_t>(n);
    }
  }
  int64_t request(const std::string& method, json::object params) {
    const int64_t id = ++id_;
    send(json::serialize(json::object{{"id", id}, {"method", method}, {"params", std::move(params)}}));
    return id;
  }
  // The next line as JSON. A line that is not JSON fails the test.
  json::object next(int timeoutMs = 60000) {
    const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    for (;;) {
      const size_t nl = buf_.find('\n');
      if (nl != std::string::npos) {
        const std::string line = buf_.substr(0, nl);
        buf_.erase(0, nl + 1);
        boost::system::error_code ec;
        json::value v = json::parse(line, ec);
        BOOST_REQUIRE_MESSAGE(!ec && v.is_object(), "not a JSON line: " + line.substr(0, 200));
        return v.as_object();
      }
      const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
        end - std::chrono::steady_clock::now()).count();
      pollfd p{out_, POLLIN, 0};
      BOOST_REQUIRE_MESSAGE(left > 0 && ::poll(&p, 1, static_cast<int>(left)) > 0, "no reply");
      char chunk[65536];
      const ssize_t n = ::read(out_, chunk, sizeof chunk);
      BOOST_REQUIRE_MESSAGE(n > 0, "cesh rpc closed its stdout");
      buf_.append(chunk, static_cast<size_t>(n));
    }
  }
  json::object call(const std::string& method, json::object params) {
    const int64_t id = request(method, std::move(params));
    json::object r = next();
    BOOST_REQUIRE_EQUAL(r.at("id").as_int64(), id);
    return r;
  }
  // The result of a request that must succeed.
  json::object ok(const std::string& method, json::object params) {
    json::object r = call(method, std::move(params));
    BOOST_REQUIRE_MESSAGE(r.at("ok").as_bool(), method + ": " + json::serialize(r));
    return r.at("result").as_object();
  }
  // A request that must fail with `code` and `preExec`.
  void err(const std::string& method, json::object params, const std::string& code, bool preExec) {
    check(call(method, std::move(params)), code, preExec, method);
  }
  static void check(const json::object& r, const std::string& code, bool preExec,
                    const std::string& what) {
    BOOST_REQUIRE_MESSAGE(!r.at("ok").as_bool(), what + ": " + json::serialize(r));
    const json::object& e = r.at("error").as_object();
    BOOST_CHECK_MESSAGE(str(e, "code") == code, what + ": " + json::serialize(r));
    BOOST_CHECK_MESSAGE(e.at("pre_exec").as_bool() == preExec, what + ": " + json::serialize(r));
    BOOST_CHECK(!e.at("message").as_string().empty());
  }

  void closeStdin() { ::close(in_); in_ = -1; }
  // The exit code, or -1 when the process does not end.
  int wait() {
    int st = 0;
    if (!waitUntil([&] { return ::waitpid(pid_, &st, WNOHANG) == pid_; })) return -1;
    pid_ = -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 1000 + WTERMSIG(st);
  }
  // UDP sockets that the process has open.
  size_t udpSockets() const {
    std::set<std::string> udp;
    for (const char* table : {"/proc/net/udp", "/proc/net/udp6"}) {
      std::ifstream f(table);
      std::string line;
      std::getline(f, line);
      while (std::getline(f, line)) {
        std::istringstream is(line);
        std::string w;
        for (int i = 0; i < 10; ++i) is >> w;
        udp.insert("socket:[" + w + "]");
      }
    }
    size_t n = 0;
    std::error_code ec;
    for (const auto& e : std::filesystem::directory_iterator(
           "/proc/" + std::to_string(pid_) + "/fd", ec)) {
      const auto to = std::filesystem::read_symlink(e.path(), ec);
      if (!ec && udp.count(to.string())) ++n;
    }
    return n;
  }

private:
  fs::path home_;
  pid_t pid_ = -1;
  int in_ = -1, out_ = -1;
  int64_t id_ = 0;
  std::string buf_;
};

struct RpcFixture {
  fs::path tempDir = makeUniqueTempDir("cesh_rpc");
  std::unique_ptr<CesServer> server;
  CesConfig cfg;
  uint16_t port = 0;
  KeyPair owner, friendKey;
  std::string wallet;
  std::unique_ptr<RpcProcess> rpc;

  RpcFixture() {
    blog::init();
    blog::set_level(blog::fatal);
    minx::Hash serverPriv;
    serverPriv.fill(0xD7);
    cfg = makeTestConfig(tempDir, serverPriv, std::numeric_limits<uint64_t>::max());
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = {{"/ces/file/1", "builtin:file"},
                         {"/ces/compute/1", "builtin:compute"},
                         {"/ces/lua/1", "builtin:lua"}};
    cfg.cesFileStoreMaxBytes = 64ull * 1024 * 1024;
    cfg.feeFileRent = 1;
    cfg.computeMaxInstances = 8;
    cfg.feeComputeSlotSec = 1;
    cfg.cesComputeChildBinary = ces::e2e::findBinary("cesluajitd");
    cfg.cesComputeWorkerBinary = ces::e2e::findBinary("cesluaworkerd");
    cfg.cesComputeUser = "";
    cfg.cesComputeWorkDir = (tempDir / "cescompute").string();
    start(0);
    server->_brr(owner.getPublicKeyAsHash(), 50'000'000'000);
    server->_brr(friendKey.getPublicKeyAsHash(), 50'000'000'000);
    BOOST_REQUIRE(server->_registerKeyName(owner.getPublicKeyAsHash(), "owner"));

    wallet = (tempDir / "wallet").string();
    std::ofstream(wallet) << "00" << owner.getPrivateKeyHexStr() << "\n"
                          << "00" << friendKey.getPrivateKeyHexStr() << "\n";
    // The wallet that a person has. rpc must never read it.
    fs::create_directories(tempDir / ".cesh");
    fs::copy_file(wallet, tempDir / ".cesh" / "CESH_WALLET");
    rpc = std::make_unique<RpcProcess>(ces::e2e::findCeshBinary(), tempDir);
  }
  ~RpcFixture() {
    rpc.reset();
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(tempDir, ec);
  }
  void start(uint16_t at) {
    server = std::make_unique<CesServer>(cfg);
    port = server->start(at);
    BOOST_REQUIRE_GT(port, 0);
  }

  // The params that select the session, and `more`.
  json::object p(json::object more = {}) {
    more["server"] = "localhost:" + std::to_string(port);
    more["wallet"] = wallet;
    return more;
  }
  std::string home() const { return "/h/" + owner.getPublicKeyHexStr() + "/"; }
  // Move the last rent charge of `path` back, as if `days` had passed at the base price.
  void ageFile(const std::string& path, int64_t days) {
    ageRent(server->_config().cesFileStoreDir + path + ".sidecar.toml",
            static_cast<uint64_t>(days) * 86'400'000'000);
  }
};

}  // namespace

BOOST_FIXTURE_TEST_SUITE(CeshRpcE2ETests, RpcFixture)

BOOST_AUTO_TEST_CASE(ControlMethodsAndBadRequestsKeepTheProcess) {
  json::object v = rpc->ok("version", {});
  BOOST_CHECK_EQUAL(num(v, "protocol"), 1);
  std::set<std::string> names;
  for (const auto& m : v.at("methods").as_array()) names.insert(json::value_to<std::string>(m));
  for (const char* m :
       {"version", "shutdown", "wallet_info", "ping", "peer_info", "balance", "server_info",
        "builtin_info", "mine", "transfer", "cross_transfer", "file_put", "file_get", "file_stat",
        "file_deposit", "file_delete", "alias_set", "alias_get", "service_create",
        "service_resolve", "service_list", "service_update", "service_stop", "service_destroy",
        "compute_call", "compute_ps", "compute_instances", "compute_kill", "compute_spawn",
        "lua_http", "think", "mail_send", "keyname_register", "keyname_resolve", "service_start"})
    BOOST_CHECK_MESSAGE(names.count(m), m);

  // A bad line gets an error with a null id, and the next line is a request.
  auto bad = [&](const std::string& line, const std::string& code) {
    rpc->send(line);
    const json::object r = rpc->next();
    BOOST_CHECK(r.at("id").is_null());
    RpcProcess::check(r, code, true, line.substr(0, 60));
  };
  bad("{\"id\":1,", "BAD_JSON");
  bad("hello", "BAD_JSON");
  bad(std::string("\xff\xfe{}"), "BAD_JSON");
  bad("[1,2]", "BAD_REQUEST");
  bad("{\"method\":\"version\"}", "BAD_REQUEST");
  bad("{\"id\":1.5,\"method\":\"version\"}", "BAD_REQUEST");
  bad(std::string(200, '['), "BAD_JSON");
  bad("{\"id\":1,\"x\":\"" + std::string(17 * 1024 * 1024, 'a') + "\"}", "LINE_TOO_LONG");
  rpc->send("");   // an empty line is no request
  rpc->send("{\"id\":\"text id\",\"method\":\"version\"}\r");
  BOOST_CHECK_EQUAL(str(rpc->next(), "id"), "text id");

  rpc->err("nothing", {}, "UNKNOWN_METHOD", true);
  rpc->err("ping", {}, "BAD_PARAMS", true);
  for (const char* s : {"localhost", "localhost:", ":1", "localhost:70000", "localhost:x"})
    rpc->err("ping", {{"server", s}}, "BAD_PARAMS", true);
  rpc->err("ping", {{"server", "localhost:1"}, {"sever_key", "00"}}, "BAD_PARAMS", true);
  rpc->err("file_stat", p({{"path", 5}}), "BAD_PARAMS", true);
  rpc->err("file_deposit", p({{"path", "x"}, {"amount", -1}}), "BAD_PARAMS", true);
  rpc->err("file_put", p({{"path", "x"}, {"data_b64", "a?=="}}), "BAD_PARAMS", true);
  rpc->err("file_put", p({{"path", "x"}, {"data", "a"}, {"data_b64", "YQ=="}}), "BAD_PARAMS", true);

  // The wallet comes from the request only, never from $HOME.
  const std::string at = "localhost:" + std::to_string(port);
  for (const char* m : {"file_stat", "transfer", "compute_ps", "server_info", "mine", "think"})
    rpc->err(m, {{"server", at}}, "NO_WALLET", true);
  rpc->err("wallet_info", {}, "NO_WALLET", true);
  rpc->err("balance", {{"server", at}}, "NO_WALLET", true);
  rpc->err("balance", {{"server", at}, {"wallet", "/no/such/file"}}, "BAD_WALLET", true);
  rpc->err("balance", {{"server", at}, {"wallet", wallet}, {"account", "@7"}}, "BAD_WALLET", true);

  const json::object w = rpc->ok("wallet_info", {{"wallet", wallet}, {"account", "@1"}});
  BOOST_CHECK_EQUAL(str(w, "pubkey"), friendKey.getPublicKeyHexStr());
  BOOST_CHECK_EQUAL(str(w, "home"), "/h/" + friendKey.getPublicKeyHexStr() + "/");
  BOOST_CHECK_EQUAL(num(w, "keys"), 2);

  // The end of stdin ends the process, after the replies of the open requests.
  rpc->request("balance", p());
  rpc->closeStdin();
  BOOST_CHECK(rpc->next().at("ok").as_bool());
  BOOST_CHECK_EQUAL(rpc->wait(), 0);
}

BOOST_AUTO_TEST_CASE(ShutdownAnswersTheOpenRequestsFirst) {
  const int64_t a = rpc->request("balance", p());
  const int64_t b = rpc->request("shutdown", {});
  BOOST_CHECK_EQUAL(rpc->next().at("id").as_int64(), a);
  const json::object r = rpc->next();
  BOOST_CHECK_EQUAL(r.at("id").as_int64(), b);
  BOOST_CHECK(r.at("ok").as_bool());
  BOOST_CHECK_EQUAL(rpc->wait(), 0);
}

// Signed operations of one key, sent with no wait between them. Each one gets
// its own nonce, in order, over one socket.
BOOST_AUTO_TEST_CASE(ABurstOfTransfersHasNoNonceRaceAndUsesOneConnection) {
  const json::object ping = rpc->ok("ping", {{"server", "localhost:" + std::to_string(port)}});
  BOOST_CHECK_EQUAL(str(ping, "status"), "ok");
  BOOST_CHECK_EQUAL(num(ping, "rpcPort"), server->_rpcBoundPort());
  BOOST_CHECK(ping.contains("rtt_ms"));

  const int64_t before = num(rpc->ok("balance", p({{"account", "@1"}})), "balance");
  const size_t sockets = rpc->udpSockets();
  constexpr int kCount = 40;
  std::vector<int64_t> ids;
  for (int i = 0; i < kCount; ++i)
    ids.push_back(rpc->request("transfer", p({{"to", "@1"}, {"amount", 1000 + i}})));
  int64_t sent = 0;
  for (int i = 0; i < kCount; ++i) {
    const json::object r = rpc->next();
    BOOST_CHECK_MESSAGE(r.at("ok").as_bool(), json::serialize(r));
    BOOST_CHECK_EQUAL(r.at("id").as_int64(), ids[size_t(i)]);
    sent += 1000 + i;
  }
  // The one socket of the owner's session, on top of those before.
  BOOST_CHECK_EQUAL(rpc->udpSockets(), sockets + 1);

  // One key in each of its forms is one session, so its nonces do not race.
  const std::string key = minx::hashToString(server->_serverKeyPair().getPublicKeyAsHash());
  const std::vector<json::object> forms = {
    {}, {{"account", "@0"}}, {{"account", owner.getPublicKeyHexStr()}}, {{"server_key", key}},
    {{"rpc_port", server->_rpcBoundPort()}}, {{"wallet", tempDir.string() + "/./wallet"}}};
  for (int i = 0; i < 30; ++i) {
    json::object q = forms[size_t(i) % forms.size()];
    q["to"] = "@1";
    q["amount"] = 1;
    const json::value w = q.contains("wallet") ? q.at("wallet") : json::value(wallet);
    q = p(std::move(q));
    q["wallet"] = w;
    rpc->request("transfer", std::move(q));
  }
  for (int i = 0; i < 30; ++i) {
    const json::object r = rpc->next();
    BOOST_CHECK_MESSAGE(r.at("ok").as_bool(), json::serialize(r));
  }
  sent += 30;
  BOOST_CHECK_EQUAL(rpc->udpSockets(), sockets + 1);
  BOOST_CHECK_EQUAL(num(rpc->ok("balance", p({{"account", "@1"}})), "balance"), before + sent);

  // Reads on the rpc port keep one more connection, for all of them.
  rpc->ok("file_put", p({{"path", "burst.txt"}, {"data", "x"}, {"deposit", 1000000}}));
  const size_t withFile = rpc->udpSockets();
  for (int i = 0; i < 20; ++i) rpc->request("file_stat", p({{"path", "burst.txt"}}));
  for (int i = 0; i < 20; ++i) BOOST_CHECK(rpc->next().at("ok").as_bool());
  BOOST_CHECK_EQUAL(rpc->udpSockets(), withFile);

  BOOST_CHECK_GE(num(rpc->ok("close_sessions", {}), "closed"), 2);
  BOOST_CHECK_EQUAL(rpc->udpSockets(), 0u);
  rpc->ok("file_stat", p({{"path", "burst.txt"}}));

  // Sessions of other keys run beside this one, and the pool has a limit.
  for (int i = 0; i < 40; ++i) {
    KeyPair k;
    const std::string w = (tempDir / ("w" + std::to_string(i))).string();
    std::ofstream(w) << "00" << k.getPrivateKeyHexStr() << "\n";
    rpc->request("balance", {{"server", "localhost:" + std::to_string(port)}, {"wallet", w}});
  }
  for (int i = 0; i < 40; ++i) {
    const json::object r = rpc->next();
    BOOST_REQUIRE_MESSAGE(r.at("ok").as_bool(), json::serialize(r));
    BOOST_CHECK(!r.at("result").as_object().at("exists").as_bool());
  }
  BOOST_CHECK_LE(rpc->udpSockets(), 33u);
}

BOOST_AUTO_TEST_CASE(FilesRoundTripBinary) {
  std::string data;
  for (int i = 0; i < 700 * 1024; ++i) data.push_back(static_cast<char>((i * 31 + i / 256) & 0xFF));
  json::object st = rpc->ok("file_put", p({{"path", "blob.bin"}, {"data_b64", b64(data)},
                                           {"deposit", 100000000}}));
  BOOST_CHECK_EQUAL(str(st, "remote"), home() + "blob.bin");
  BOOST_CHECK_EQUAL(num(st, "size"), int64_t(data.size()));

  const json::object got = rpc->ok("file_get", p({{"path", home() + "blob.bin"}}));
  BOOST_CHECK(unb64(str(got, "data_b64")) == data);

  st = rpc->ok("file_stat", p({{"path", "/h/@0/blob.bin"}}));
  BOOST_CHECK_EQUAL(str(st, "owner"), owner.getPublicKeyHexStr());
  const json::object dep = rpc->ok("file_deposit", p({{"path", "blob.bin"}, {"amount", 5000}}));
  BOOST_CHECK_LE(num(dep, "balance"), num(st, "balance") + 5000);
  BOOST_CHECK_GE(num(dep, "balance"), num(st, "balance") + 5000 - 1000);

  // A shorter content, with the default deposit, and local files.
  const std::string in = (tempDir / "in.txt").string(), out = (tempDir / "out.txt").string();
  std::ofstream(in) << "from a file";
  st = rpc->ok("file_put", p({{"path", "blob.bin"}, {"file_path", in}}));
  BOOST_CHECK_EQUAL(num(st, "size"), 11);
  const json::object toFile = rpc->ok("file_get", p({{"path", "blob.bin"}, {"out_path", out}}));
  BOOST_CHECK(!toFile.contains("data_b64"));
  std::ifstream f(out);
  BOOST_CHECK_EQUAL(std::string(std::istreambuf_iterator<char>(f), {}), "from a file");

  rpc->err("file_get", p({{"path", "blob.bin"}, {"max_bytes", 5}}), "TOO_BIG", true);
  rpc->err("file_put", p({{"path", "x"}, {"file_path", "/no/such/file"}}), "LOCAL_FILE", true);
  rpc->err("file_put", p({{"path", "/p/x"}, {"data", "abc"}, {"deposit", 90'000'000'000}}),
           "INSUFFICIENT_BALANCE", true);
  rpc->err("file_delete", p({{"path", "blob.bin"}, {"account", "@1"}}), "FILE_NOT_FOUND", true);
  rpc->err("file_delete", p({{"path", home() + "blob.bin"}, {"account", "@1"}}), "NOT_OWNER", true);
  rpc->ok("file_delete", p({{"path", "blob.bin"}}));
  rpc->err("file_stat", p({{"path", "blob.bin"}}), "FILE_NOT_FOUND", true);
  rpc->err("file_get", p({{"path", "blob.bin"}}), "FILE_NOT_FOUND", true);
}

// An upload that got no answer to its first question changed nothing.
BOOST_AUTO_TEST_CASE(AnUploadThatOnlyAskedCanBeSentAgain) {
  const json::object put = p({{"path", "asked.txt"}, {"data", "one"}, {"deposit", 5'000'000}});
  rpc->ok("file_put", put);   // now the connection is open
  std::promise<void> release;
  boost::asio::post(server->_rpcTaskIOExecutor(), [f = release.get_future().share()] { f.wait(); });
  json::object again = put;
  again["timeout_ms"] = 200;
  rpc->err("file_put", again, "TIMEOUT", true);
  release.set_value();
  rpc->ok("file_put", put);
}

BOOST_AUTO_TEST_CASE(AServiceFromCreateToDestroy) {
  auto code = [](const std::string& tag) {
    return "function on_l2call(memo)\n"
           "  if memo == 'slow' then ces.sleep(20000) end\n"
           "  if memo == 'raw' then return '\\255\\0x' end\n"
           "  return '" + tag + ":' .. #memo .. ':' .. ces.sha256(memo):byte(1)\n"
           "end\nces.run()\n";
  };
  auto shaHex = [](const std::string& s) {
    return minx::hashToString(ces::sha256(reinterpret_cast<const uint8_t*>(s.data()), s.size()));
  };
  const std::string v1 = code("v1"), v2 = code("v2");
  rpc->ok("file_put", p({{"path", "v1.lua"}, {"data", v1}, {"deposit", 5000000}}));
  rpc->ok("file_put", p({{"path", "v2.lua"}, {"data", v2}, {"deposit", 5000000}}));

  rpc->err("service_create", p({{"path", "app@owner"}, {"code_path", "nope@owner"}, {"deposit", 1}}),
           "FILE_NOT_FOUND", true);
  rpc->err("service_create", p({{"path", "app@owner"}, {"code_path", home() + "v1.lua"},
                                {"wake_policy", "sometimes"}}), "BAD_PARAMS", true);
  // The create is done, and then the start has too few credits. So the request
  // changed something.
  rpc->err("service_create", p({{"path", "poor@owner"}, {"code_path", home() + "v1.lua"},
                                {"deposit", 1000}, {"start", true}}),
           "COMPUTE_FUND_TOO_LOW", false);
  // Resolving a drained hibernated service reports canWake=false, lowBalance=true
  // without waking it.
  json::object pr = rpc->ok("service_resolve", p({{"target", "poor@owner"}}));
  BOOST_CHECK_EQUAL(str(pr, "state"), "hibernated");
  BOOST_CHECK_EQUAL(num(pr, "pid"), 0);
  BOOST_CHECK(!pr.at("canWake").as_bool());
  BOOST_CHECK(pr.at("lowBalance").as_bool());
  // Top up to exact serviceComputeReserve(): still cannot wake.
  const uint64_t res = server->fileHandler()->serviceComputeReserve();
  const uint64_t poorBal = json::value_to<uint64_t>(
      rpc->ok("file_stat", p({{"path", "poor"}})).at("balance"));
  BOOST_REQUIRE_LT(poorBal, res);
  rpc->ok("file_deposit", p({{"path", "poor"}, {"amount", res - poorBal}}));
  pr = rpc->ok("service_resolve", p({{"target", "poor@owner"}}));
  BOOST_CHECK_EQUAL(str(pr, "state"), "hibernated");
  BOOST_CHECK_EQUAL(num(pr, "pid"), 0);
  BOOST_CHECK(!pr.at("canWake").as_bool());
  BOOST_CHECK(pr.at("lowBalance").as_bool());
  // Deposit wake upfront (60s * slot 1): canWake flips to true, still hibernated.
  rpc->ok("file_deposit", p({{"path", "poor"}, {"amount", 60}}));
  pr = rpc->ok("service_resolve", p({{"target", "poor@owner"}}));
  BOOST_CHECK_EQUAL(str(pr, "state"), "hibernated");
  BOOST_CHECK_EQUAL(num(pr, "pid"), 0);
  BOOST_CHECK(pr.at("canWake").as_bool());
  BOOST_CHECK(!pr.at("lowBalance").as_bool());
  rpc->ok("service_destroy", p({{"target", "poor@owner"}}));

  json::object r = rpc->ok("service_create", p({{"path", "app@owner"}, {"pin", true},
                                                {"code_path", home() + "v1.lua"},
                                                {"deposit", 20000000}, {"start", true}}));
  BOOST_CHECK_EQUAL(str(r, "codeSha256"), shaHex(v1));
  BOOST_CHECK_GT(num(r, "pid"), 0);
  rpc->err("service_create", p({{"path", "app@owner"}, {"code_path", home() + "v1.lua"},
                                {"deposit", 20000000}}), "PATH_CONFLICT", true);

  r = rpc->ok("service_resolve", p({{"target", "app@owner"}}));
  BOOST_CHECK_EQUAL(str(r, "state"), "online");
  BOOST_CHECK_EQUAL(str(r, "tier"), "micro");
  BOOST_CHECK_EQUAL(str(r, "runningCodeSha256"), shaHex(v1));
  BOOST_CHECK(r.at("canWake").as_bool());
  BOOST_CHECK(!r.at("lowBalance").as_bool());
  const json::object missing = rpc->ok("service_resolve", p({{"target", "none@owner"}}));
  BOOST_CHECK(!missing.at("exists").as_bool());
  BOOST_CHECK(!missing.at("canWake").as_bool());
  BOOST_CHECK(!missing.at("lowBalance").as_bool());

  // A memo with newlines and any bytes, larger than the 8 KiB of a command line.
  std::string memo;
  for (int i = 0; i < 40000; ++i) memo.push_back(static_cast<char>(i % 256));
  auto expect = [&](const std::string& tag, const std::string& m) {
    const minx::Hash h = ces::sha256(reinterpret_cast<const uint8_t*>(m.data()), m.size());
    return tag + ":" + std::to_string(m.size()) + ":" + std::to_string(h[0]);
  };
  r = rpc->ok("compute_call", p({{"target", "app@owner"}, {"memo_b64", b64(memo)}, {"value", 5}}));
  BOOST_CHECK_EQUAL(str(r, "reply"), expect("v1", memo));
  BOOST_CHECK_EQUAL(unb64(str(r, "reply_b64")), expect("v1", memo));
  const std::string lines = "line one\nline \"two\"\n\ttab";
  r = rpc->ok("compute_call", p({{"target", "app@owner"}, {"memo", lines}}));
  BOOST_CHECK_EQUAL(str(r, "reply"), expect("v1", lines));
  // A reply that is not text comes as bytes only.
  r = rpc->ok("compute_call", p({{"target", "app@owner"}, {"memo", "raw"}}));
  BOOST_CHECK(r.at("reply").is_null());
  BOOST_CHECK(unb64(str(r, "reply_b64")) == std::string("\xff\0x", 3));

  // An update with no restart: the pin is v2, and v1 runs.
  r = rpc->ok("service_update", p({{"target", "app@owner"}, {"code_path", home() + "v2.lua"},
                                   {"pin", true}, {"restart", false}}));
  BOOST_CHECK_EQUAL(str(r, "codeSha256"), shaHex(v2));
  r = rpc->ok("service_resolve", p({{"target", "app@owner"}}));
  BOOST_CHECK_EQUAL(str(r, "codeSha256"), shaHex(v2));
  BOOST_CHECK_EQUAL(str(r, "runningCodeSha256"), shaHex(v1));
  // The restart is the default of an update of the code.
  rpc->ok("service_update", p({{"target", "app@owner"}, {"code_path", home() + "v2.lua"},
                               {"pin", true}}));
  r = rpc->ok("compute_call", p({{"target", "app@owner"}, {"memo", "hi"}}));
  BOOST_CHECK_EQUAL(str(r, "reply"), expect("v2", "hi"));
  rpc->err("service_update", p({{"target", "none@owner"}, {"pin", true}}), "FILE_NOT_FOUND", true);

  // The deadline of the request hangs up on the call. The program started it, so
  // the outcome is not known, and the session goes on.
  const auto t0 = std::chrono::steady_clock::now();
  rpc->err("compute_call", p({{"target", "app@owner"}, {"memo", "slow"}, {"timeout_ms", 200}}),
           "TIMEOUT", false);
  BOOST_CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(10));
  rpc->ok("compute_call", p({{"target", "app@owner"}, {"memo", "hi"}}));

  // An alias of a named account leads to the service.
  rpc->ok("keyname_register", p({{"name", "short"}, {"account", "@1"}}));
  r = rpc->ok("keyname_resolve", p({{"name", "short"}}));
  BOOST_CHECK_EQUAL(str(r, "key"), friendKey.getPublicKeyHexStr());
  BOOST_CHECK(!rpc->ok("alias_get", p({{"account", "@1"}})).at("found").as_bool());
  r = rpc->ok("alias_set", p({{"text", "service:app@owner and more"}, {"account", "@1"}}));
  const int64_t alias = num(r, "aliasId");
  rpc->ok("alias_set", p({{"text", "service:app@owner"}, {"account", "@1"}}));
  r = rpc->ok("alias_get", p({{"account", "@1"}}));
  BOOST_CHECK_EQUAL(num(r, "aliasId"), alias);
  BOOST_CHECK_EQUAL(str(r, "text"), "service:app@owner");
  r = rpc->ok("alias_get", p({{"key", "short"}}));
  BOOST_CHECK_EQUAL(str(r, "text"), "service:app@owner");
  r = rpc->ok("service_resolve", p({{"target", "short"}}));
  BOOST_CHECK_EQUAL(str(r, "path"), home() + "app");

  // Stop, and the calls to a manual service that does not run.
  rpc->ok("service_update", p({{"target", "app@owner"}, {"wake_policy", "manual"}}));
  BOOST_CHECK(rpc->ok("service_stop", p({{"target", "app@owner"}})).at("wasRunning").as_bool());
  r = rpc->ok("service_resolve", p({{"target", "app@owner"}}));
  BOOST_CHECK_EQUAL(str(r, "state"), "offline");
  BOOST_CHECK_EQUAL(str(r, "runningCodeSha256"), "");
  rpc->err("compute_call", p({{"target", "app@owner"}}), "COMPUTE_SERVICE_OFFLINE", true);
  rpc->err("compute_call", p({{"target", "none@owner"}}), "TARGET_NOT_FOUND", true);
  rpc->ok("service_start", p({{"target", "app@owner"}}));

  const json::object list = rpc->ok("service_list", p());
  BOOST_REQUIRE_EQUAL(list.at("services").as_array().size(), 1u);
  rpc->ok("service_destroy", p({{"target", "app@owner"}}));
  BOOST_CHECK(!rpc->ok("service_resolve", p({{"target", "app@owner"}})).at("exists").as_bool());
}

BOOST_AUTO_TEST_CASE(InstancesByPidAndTheErrorsOfTheLedger) {
  rpc->ok("file_put", p({{"path", "echo.lua"}, {"deposit", 50000000},
                         {"data", "function on_l2call(m) return m end\nces.run()\n"}}));
  const int64_t pid = num(rpc->ok("compute_spawn", p({{"path", "echo.lua"}})), "pid");
  json::object r = rpc->ok("compute_instances", p({{"path", "echo.lua"}}));
  BOOST_REQUIRE_EQUAL(r.at("instances").as_array().size(), 1u);
  BOOST_CHECK_EQUAL(num(r.at("instances").as_array()[0].as_object(), "pid"), pid);
  // INSTANCES gives no balance, so there is no field with a false 0. The list of the owner
  // has the true one.
  BOOST_CHECK(!r.at("instances").as_array()[0].as_object().contains("fileBalance"));
  const json::object ps = rpc->ok("compute_ps", p());
  BOOST_REQUIRE_EQUAL(ps.at("instances").as_array().size(), 1u);
  BOOST_CHECK_GT(num(ps.at("instances").as_array()[0].as_object(), "fileBalance"), 0);
  // A launch gives the pid before the program runs, and the call waits for the program.
  BOOST_CHECK_EQUAL(str(rpc->ok("compute_call", p({{"pid", pid}, {"memo", "yo"}})), "reply"), "yo");
  rpc->err("compute_call", p({{"pid", pid}, {"target", "x@owner"}}), "BAD_PARAMS", true);
  rpc->ok("compute_kill", p({{"pid", pid}}));
  BOOST_REQUIRE(waitInstanceGone(*server, static_cast<uint64_t>(pid)));
  rpc->err("compute_call", p({{"pid", pid}}), "COMPUTE_INSTANCE_NOT_FOUND", true);
  rpc->err("compute_kill", p({{"pid", pid}}), "COMPUTE_INSTANCE_NOT_FOUND", true);

  const std::string nobody = KeyPair().getPublicKeyHexStr();
  rpc->err("transfer", p({{"to", nobody}, {"amount", 1}}), "TARGET_NOT_FOUND", true);
  rpc->err("transfer", p({{"to", "no_such_name"}, {"amount", 1}}), "BAD_PARAMS", true);
  // A name that is too long is no name, and not a server that does not answer.
  rpc->err("transfer", p({{"to", nobody.substr(1)}, {"amount", 1}}), "BAD_PARAMS", true);
  BOOST_CHECK(!rpc->ok("keyname_resolve", p({{"name", std::string(33, 'a')}})).at("found").as_bool());
  rpc->err("transfer", p({{"to", "@1"}, {"amount", 90'000'000'000}}), "INSUFFICIENT_BALANCE", true);
  rpc->ok("transfer", p({{"to", nobody}, {"amount", 1000000}, {"open", true}}));
  rpc->err("cross_transfer", p({{"to", "@1"}, {"amount", 5}, {"dest_server", "example.com:1"}}),
           "UNKNOWN_PEER", true);
  // A wrong param is found before anything is sent, so it is no fault of the server.
  rpc->err("service_create", p({{"path", "s@owner"}, {"code_path", "echo.lua"},
                                {"sha256", std::string(63, 'a') + "l"}}), "BAD_PARAMS", true);
  rpc->err("cross_transfer", p({{"to", "@1"}, {"amount", 5}, {"dest_server", std::string(256, 'a')}}),
           "BAD_PARAMS", true);
  for (const size_t n : {600u, 1300u})
    rpc->err("file_put", p({{"path", std::string(n, 'a')}, {"data", "x"}, {"deposit", 1000000}}),
             "BAD_NAME", true);

  BOOST_CHECK(rpc->ok("server_info", p()).contains("builtin"));
  BOOST_CHECK(rpc->ok("builtin_info", p({{"name", "file"}})).contains("feeFileRent"));
  r = rpc->ok("peer_info", {{"server", "localhost:" + std::to_string(port)}, {"index", 0}});
  BOOST_CHECK(!r.at("found").as_bool());
  // This server mounts no think and no mail.
  rpc->err("think", p({{"prompt", "hi"}}), "PROTO_REJECTED", true);
  rpc->err("mail_send", p({{"to", "a@b.c"}, {"subject", "s"}, {"body", "b"}}), "PROTO_REJECTED", true);

  // The time of the request also limits a new connection to a dead rpc port. With no
  // such limit the connection gives up after 3 s.
  rpc->ok("close_sessions", {});
  const auto t0 = std::chrono::steady_clock::now();
  rpc->err("file_stat", p({{"path", "echo.lua"}, {"rpc_port", 1}, {"timeout_ms", 100}}),
           "UNREACHABLE", true);
  BOOST_CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::milliseconds(2000));

  // The key that the caller expects, or none.
  const std::string key = minx::hashToString(server->_serverKeyPair().getPublicKeyAsHash());
  rpc->ok("balance", p({{"server_key", key}}));
  rpc->ok("file_stat", p({{"path", "echo.lua"}, {"server_key", key},
                          {"rpc_port", server->_rpcBoundPort()}}));
  rpc->err("transfer", p({{"to", "@1"}, {"amount", 1}, {"server_key", nobody}}),
           "SERVER_KEY_MISMATCH", true);
}

// A transfer to a name takes the signed answer for the name. So a false answer to the
// free question moves no credits.
BOOST_AUTO_TEST_CASE(ATransferToANameTakesTheSignedAnswer) {
  const minx::Hash friendHash = friendKey.getPublicKeyAsHash();
  BOOST_REQUIRE(server->_registerKeyName(friendHash, "friend"));
  const KeyPair liar;
  const minx::Hash liarHash = liar.getPublicKeyAsHash();
  server->_brr(liarHash, 1000);
  server->_drainLogic();
  const int64_t friendHad = server->_balanceOf(friendHash);

  ces::e2e::LyingRelay relay(port, liarHash);
  const auto via = [&](json::object more) {
    json::object q = p(std::move(more));
    q["server"] = "localhost:" + std::to_string(relay.port);
    return q;
  };
  BOOST_CHECK_EQUAL(str(rpc->ok("keyname_resolve", via({{"name", "friend"}})), "key"),
                    liar.getPublicKeyHexStr());
  const json::object paid = rpc->ok("transfer", via({{"to", "friend"}, {"amount", 7}}));
  BOOST_CHECK_EQUAL(str(paid, "to"), friendKey.getPublicKeyHexStr());
  server->_drainLogic();
  BOOST_CHECK_EQUAL(server->_balanceOf(friendHash), friendHad + 7);
  BOOST_CHECK_EQUAL(server->_balanceOf(liarHash), 1000);
}

// The server restarts on its port, with a new rpc port. The same session goes on.
BOOST_AUTO_TEST_CASE(ASessionOutlivesARestartOfTheServer) {
  rpc->ok("file_put", p({{"path", "keep.txt"}, {"data", "kept"}, {"deposit", 10000000}}));
  const int64_t before = num(rpc->ok("balance", p({{"account", "@1"}})), "balance");
  server->stop();
  server.reset();

  // Nobody answers: nothing was sent, so nothing changed.
  rpc->ok("_test_quiet", {});
  rpc->err("transfer", p({{"to", "@1"}, {"amount", 7}, {"timeout_ms", 450}}), "UNREACHABLE", true);
  rpc->err("file_deposit", p({{"path", "keep.txt"}, {"amount", 7}, {"timeout_ms", 300}}),
           "UNREACHABLE", true);

  start(port);
  rpc->ok("transfer", p({{"to", "@1"}, {"amount", 7}}));
  rpc->ok("file_deposit", p({{"path", "keep.txt"}, {"amount", 7}}));
  BOOST_CHECK_EQUAL(unb64(str(rpc->ok("file_get", p({{"path", "keep.txt"}})), "data_b64")), "kept");
  BOOST_CHECK_EQUAL(num(rpc->ok("balance", p({{"account", "@1"}})), "balance"), before + 7);

  // A restart with no quiet time. A read gives the dead connection a quarter of its
  // time, and goes on.
  server->stop();
  server.reset();
  start(port);
  BOOST_CHECK_EQUAL(str(rpc->ok("file_stat", p({{"path", "keep.txt"}, {"timeout_ms", 2000}})), "remote"),
                    home() + "keep.txt");
  rpc->ok("file_deposit", p({{"path", "keep.txt"}, {"amount", 7}}));

  // A key name is looked up on the new server, also with no quiet time.
  rpc->ok("balance", p());
  server->stop();
  server.reset();
  start(port);
  BOOST_REQUIRE(server->_registerKeyName(friendKey.getPublicKeyAsHash(), "friend"));
  BOOST_CHECK_EQUAL(str(rpc->ok("balance", p({{"key", "friend"}, {"timeout_ms", 1800}})), "key"),
                    friendKey.getPublicKeyHexStr());

  // Regression (P0): file_put with default deposit (queries builtin-info via
  // s.main()) after restart + quiet time forces a retry through closeAll()
  // without dangling the main-port client reference.
  server->stop();
  server.reset();
  start(port);
  rpc->ok("_test_quiet", {});
  json::object r = rpc->ok("file_put", p({{"path", "after_restart.txt"}, {"data", "safe"}}));
  BOOST_CHECK_EQUAL(num(r, "size"), 4);

  // A restart with no quiet time, and then a payment. Its question for the nonce
  // has a ticket of the old server, so it goes out again with a new one.
  rpc->ok("balance", p());
  server->stop();
  server.reset();
  start(port);
  rpc->ok("transfer", p({{"to", "@1"}, {"amount", 7}, {"timeout_ms", 1800}}));

  // The server is gone, with no quiet time. The payment was not sent.
  server->stop();
  server.reset();
  rpc->err("transfer", p({{"to", "@1"}, {"amount", 7}, {"timeout_ms", 450}}), "UNREACHABLE", true);
  start(port);

  // Another server has the address now, also with no quiet time. It gets no payment.
  rpc->ok("ping", p());
  server->stop();
  server.reset();
  fs::create_directories(tempDir / "other");
  cfg.dataDir = tempDir / "other";
  cfg.cesFileStoreDir = (tempDir / "other_store").string();
  cfg.serverPrivKey.fill(0xE9);
  start(port);
  server->_brr(owner.getPublicKeyAsHash(), 50'000'000'000);
  server->_brr(friendKey.getPublicKeyAsHash(), 1);
  server->_drainLogic();
  const json::object other =
    rpc->call("transfer", p({{"to", "@1"}, {"amount", 7}, {"timeout_ms", 900}}));
  BOOST_CHECK_MESSAGE(!other.at("ok").as_bool(), json::serialize(other));
  server->_drainLogic();
  BOOST_CHECK_EQUAL(server->_l2ProgramAccountBalanceSync(friendKey.getPublicKeyAsHash()), 1);
}

// Regression: per-link server_key verification, TOFU pinning across links,
// WrongServer -> SERVER_KEY_MISMATCH, and explicit rpc_port reset when omitted.
BOOST_AUTO_TEST_CASE(ServerKeyPinningTofuAndRpcPortReset) {
  rpc->ok("file_put", p({{"path", "pin.txt"}, {"data", "pinned"}, {"deposit", 10000000}}));

  // Start a second server with a different keypair.
  fs::path rogueDir = makeUniqueTempDir("cesh_rpc_rogue");
  minx::Hash roguePriv;
  roguePriv.fill(0xE9);
  CesConfig rogueCfg = makeTestConfig(rogueDir, roguePriv, std::numeric_limits<uint64_t>::max());
  rogueCfg.rpcPort = 0;
  rogueCfg.rpcAutoPort = true;
  rogueCfg.cesplexMounts = {{"/ces/file/1", "builtin:file"}};
  rogueCfg.cesFileStoreMaxBytes = 4ull * 1024 * 1024;
  auto rogue = std::make_unique<CesServer>(rogueCfg);
  BOOST_REQUIRE_GT(rogue->start(0), 0);
  const uint16_t rogueRpc = rogue->_rpcBoundPort();
  BOOST_REQUIRE_GT(rogueRpc, 0);
  const std::string rogueKey = minx::hashToString(rogue->_serverKeyPair().getPublicKeyAsHash());

  // 1. Fresh session + explicit rpc_port + wrong server_key -> SERVER_KEY_MISMATCH
  //    (not INTERNAL).
  rpc->ok("close_sessions", {});
  rpc->err("file_stat", p({{"path", "pin.txt"}, {"rpc_port", server->_rpcBoundPort()},
                           {"server_key", rogueKey}}),
           "SERVER_KEY_MISMATCH", true);

  // 2. TOFU pins server 1's key on first contact; a later request on the same
  //    session pointing rpc_port at the rogue server without server_key is rejected.
  rpc->ok("close_sessions", {});
  rpc->ok("file_stat", p({{"path", "pin.txt"}}));
  rpc->err("file_stat", p({{"path", "pin.txt"}, {"rpc_port", rogueRpc}}),
           "SERVER_KEY_MISMATCH", true);
  rpc->err("file_stat", p({{"path", "pin.txt"}, {"server_key", rogueKey}}),
           "SERVER_KEY_MISMATCH", true);

  // 3. Explicit rpc_port followed by omitting rpc_port reopens on the server's
  //    newly announced rpc port after a restart (does not stay stuck on old port).
  const uint16_t oldRpc = server->_rpcBoundPort();
  rpc->ok("file_stat", p({{"path", "pin.txt"}, {"rpc_port", oldRpc}}));
  server->stop();
  server.reset();
  start(port);
  // Ensure the restarted server got a distinct rpc port (or still resolves fresh).
  BOOST_CHECK_EQUAL(str(rpc->ok("file_stat", p({{"path", "pin.txt"}, {"timeout_ms", 12000}})), "remote"),
                    home() + "pin.txt");

  // 4. Regression (Round-2 P1): TOFU pin survives internal Session::closeAll()
  //    during dead-link retry; a server with a different key taking over the
  //    same main port is still rejected with SERVER_KEY_MISMATCH until explicit
  //    close_sessions destroys the Session.
  rogue->stop();
  rogue.reset();
  server->stop();
  server.reset();
  rogue = std::make_unique<CesServer>(rogueCfg);
  BOOST_REQUIRE_EQUAL(rogue->start(port), port);
  rogue->_brr(owner.getPublicKeyAsHash(), 50'000'000'000);
  // No quiet time: file_stat hits dead kept file_ link -> internal closeAll()
  // -> reconnects to rogue on `port` -> MUST reject with SERVER_KEY_MISMATCH!
  rpc->err("file_stat", p({{"path", "pin.txt"}, {"timeout_ms", 2000}}),
           "SERVER_KEY_MISMATCH", true);
  // Explicit close_sessions clears the session and allows re-TOFU on fresh Session.
  rpc->ok("close_sessions", {});
  rpc->err("file_stat", p({{"path", "pin.txt"}}), "FILE_NOT_FOUND", true);

  rogue->stop();
  rogue.reset();
  boost::system::error_code ec;
  fs::remove_all(rogueDir, ec);
}

// Regressions: JSON null optional params, file_path streaming & regular-file
// check, concurrent file_get unique .part files, service_update restart pre_exec,
// and shared multi-signer mining session.
BOOST_AUTO_TEST_CASE(AuditHardeningRegressions) {
  // The PoW engines of the server and of cesh start now, for the mining in 5.
  server->createPoWEngine(false);
  rpc->call("mine", p({{"cache_only", true}, {"timeout_ms", 1}}));

  // 1. JSON null for optional/exclusive params behaves as omitted.
  rpc->ok("file_put", p({{"path", "nulltest.txt"}, {"data", "hello"},
                         {"data_b64", nullptr}, {"file_path", nullptr},
                         {"deposit", 1000000}}));

  // 2. Non-regular file_path (directory) fails cleanly with LOCAL_FILE.
  rpc->err("file_put", p({{"path", "dir.bin"}, {"file_path", tempDir.string()},
                          {"deposit", 1000000}}),
           "LOCAL_FILE", true);

  // 3. Multi-chunk (>512 KiB) file_path upload streams cleanly and concurrent
  //    file_get to the same out_path succeeds without racing on .part.
  const fs::path bigIn = tempDir / "big_in.bin";
  const fs::path bigOut = tempDir / "big_out.bin";
  std::string payload(600 * 1024, '\0');
  for (size_t i = 0; i < payload.size(); ++i)
    payload[i] = static_cast<char>((i * 31 + 7) & 0xFF);
  {
    std::ofstream f(bigIn, std::ios::binary | std::ios::trunc);
    f.write(payload.data(), static_cast<std::streamsize>(payload.size()));
    BOOST_REQUIRE(f.good());
  }
  json::object up = rpc->ok("file_put", p({{"path", "big.bin"},
                                           {"file_path", bigIn.string()},
                                           {"deposit", 20000000}}));
  BOOST_CHECK_EQUAL(num(up, "size"), static_cast<int64_t>(payload.size()));

  const int64_t id1 = rpc->request("file_get", p({{"path", home() + "big.bin"},
                                                  {"out_path", bigOut.string()},
                                                  {"account", "@0"}}));
  const int64_t id2 = rpc->request("file_get", p({{"path", home() + "big.bin"},
                                                  {"out_path", bigOut.string()},
                                                  {"account", "@1"}}));
  json::object g1 = rpc->next();
  json::object g2 = rpc->next();
  BOOST_CHECK((g1.at("id").as_int64() == id1 && g2.at("id").as_int64() == id2) ||
              (g1.at("id").as_int64() == id2 && g2.at("id").as_int64() == id1));
  BOOST_CHECK_MESSAGE(g1.at("ok").as_bool(), json::serialize(g1));
  BOOST_CHECK_MESSAGE(g2.at("ok").as_bool(), json::serialize(g2));
  {
    std::ifstream f(bigOut, std::ios::binary);
    std::string got((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    BOOST_CHECK_EQUAL(got.size(), payload.size());
    BOOST_CHECK(got == payload);
  }

  // 4. service_update with restart:true on a running service whose wallet cannot
  //    cover restart reports pre_exec == false (step 1 already updated sidecar
  //    on disk and stopped the old activation).
  const std::string v1 = "function on_l2call(m) return 'v1:' .. m end\nces.run()\n";
  const std::string v2 = "function on_l2call(m) return 'v2:' .. m end\nces.run()\n";
  rpc->ok("file_put", p({{"path", "u1.lua"}, {"data", v1}, {"deposit", 5000000}}));
  rpc->ok("file_put", p({{"path", "u2.lua"}, {"data", v2}, {"deposit", 5000000}}));
  // The check of each second would end the program with no credits before the update.
  server->computeHandler()->testSetIdleCheckEvery(std::chrono::hours(1));
  json::object ucre = rpc->ok("service_create",
                              p({{"path", "upd@owner"}, {"code_path", home() + "u1.lua"},
                                 {"deposit", 20000000}, {"start", true}}));
  minx::Hash updProg{};
  minx::stringToHash(updProg, str(ucre, "programPubkey"));
  const int64_t updBal = server->_l2ProgramAccountBalanceSync(updProg);
  const int64_t res = static_cast<int64_t>(server->fileHandler()->serviceComputeReserve());
  BOOST_REQUIRE_GT(updBal, res);
  BOOST_REQUIRE(server->_l2DebitProgramAccountSync(updProg, updBal - res).ok);
  rpc->err("service_update", p({{"target", "upd@owner"}, {"code_path", home() + "u2.lua"},
                                {"restart", true}}),
           "COMPUTE_FUND_TOO_LOW", false);
  // JSON null for optional fields in compute_call and service_update.
  rpc->ok("file_deposit", p({{"path", "upd"}, {"amount", 20000000}}));
  rpc->ok("service_update", p({{"target", "upd@owner"}, {"code_path", nullptr},
                               {"idle_sleep_s", nullptr}, {"restart", false}}));
  json::object cr = rpc->ok("compute_call", p({{"target", "upd@owner"}, {"pid", nullptr},
                                               {"memo", "ok"}, {"memo_b64", nullptr}}));
  BOOST_CHECK_EQUAL(str(cr, "reply"), "v2:ok");
  rpc->ok("service_destroy", p({{"target", "upd@owner"}}));

  // 5. Multi-signer mine shares one mining Session per (host, port) and credits
  //    each signer's own account.
  BOOST_REQUIRE(waitUntil([&] { return server->isPoWEngineReady(); }));
  const int64_t bal0Before = server->_l2ProgramAccountBalanceSync(owner.getPublicKeyAsHash());
  const int64_t bal1Before = server->_l2ProgramAccountBalanceSync(friendKey.getPublicKeyAsHash());
  json::object m0 = rpc->ok("mine", p({{"account", "@0"}, {"count", 1}, {"cache_only", true}}));
  json::object m1 = rpc->ok("mine", p({{"account", "@1"}, {"count", 1}, {"cache_only", true}}));
  BOOST_CHECK_EQUAL(num(m0, "shares"), 1);
  BOOST_CHECK_EQUAL(num(m1, "shares"), 1);
  BOOST_CHECK_GT(server->_l2ProgramAccountBalanceSync(owner.getPublicKeyAsHash()), bal0Before);
  BOOST_CHECK_GT(server->_l2ProgramAccountBalanceSync(friendKey.getPublicKeyAsHash()), bal1Before);
  // One mining session for both signers, beside the main session of each.
  BOOST_CHECK_EQUAL(num(rpc->ok("close_sessions", {}), "closed"), 3);
}

// A server with no rpc port has no files. When it gets the port, the next request
// finds it, also when the session was never quiet.
BOOST_AUTO_TEST_CASE(ASessionFindsARpcPortThatComesLater) {
  server->stop();
  server.reset();
  cfg.rpcAutoPort = false;
  start(port);
  rpc->ok("balance", p());
  rpc->err("file_stat", p({{"path", "x"}}), "DISABLED", true);
  server->stop();
  server.reset();
  cfg.rpcAutoPort = true;
  start(port);
  rpc->err("file_stat", p({{"path", "x"}}), "FILE_NOT_FOUND", true);
}

// think and mail go to a script and a sink in this process, with no network.
BOOST_AUTO_TEST_CASE(ThinkAndMail) {
  struct Script : ThinkBackend {
    std::atomic<uint8_t> status{CES_OK};
    ThinkOutcome run(const ThinkInput& in, uint32_t, const std::atomic<bool>&,
                     const std::function<bool(std::string_view)>& onText) override {
      ThinkOutcome o;
      o.status = status;
      if (o.status != CES_OK) return o;
      onText("you said ");
      onText(in.text);
      o.billing = ThinkOutcome::kUsage;
      o.usage = {100, 40, 3};
      return o;
    }
  };
  auto script = std::make_shared<Script>();
  server->stop();
  server.reset();
  cfg.cesplexMounts["/ces/think/1"] = "builtin:think";
  cfg.thinkFeeIn = 1'000'000;
  cfg.thinkFeeOut = 2'000'000;
#ifdef CES_MAIL
  cfg.cesplexMounts["/ces/mail/1"] = "builtin:mail";
  cfg.mailFeePerMB = 1'000'000;
#endif
  start(port);
  BOOST_REQUIRE(server->thinkHandler() != nullptr);
  server->thinkHandler()->_testSetBackend(script);

  json::object r = rpc->ok("think", p({{"prompt", "line \"1\"\nline 2 \u00e9"}}));
  BOOST_CHECK_EQUAL(str(r, "text"), "you said line \"1\"\nline 2 \u00e9");
  BOOST_CHECK_GT(num(r, "charged"), 0);
  BOOST_CHECK_EQUAL(num(r.at("usage").as_object(), "prompt_tokens"), 100);
  script->status = CES_ERROR_INTERNAL;
  rpc->err("think", p({{"prompt", "x"}}), "INTERNAL", false);

#ifdef CES_MAIL
  std::mutex mu;
  std::vector<CesServer::MailMessage> sent;
  server->_testSetMailSink([&](const CesServer::MailMessage& m) {
    std::lock_guard<std::mutex> lk(mu);
    sent.push_back(m);
  });
  BOOST_CHECK(rpc->ok("mail_send", p({{"to", "a@example.com"}, {"subject", "hi"},
                                      {"body", "line 1\nline 2"}})).at("sent").as_bool());
  BOOST_REQUIRE(waitUntil([&] { std::lock_guard<std::mutex> lk(mu); return !sent.empty(); }));
  BOOST_CHECK_EQUAL(sent[0].to, "a@example.com");
#endif
}

// file_get max_price_per_kb enforces price caps both client-side and atomically
// on the server before charging any readPrice, and file_stat/file_get expose pricePerKb.
BOOST_AUTO_TEST_CASE(FileGetMaxPricePerKbAtomicGuard) {
  const std::string body = "priced file payload bytes";
  const std::string remote = home() + "priced.txt";
  rpc->ok("file_put", p({{"path", "priced.txt"}, {"data", body}, {"deposit", 10'000'000}}));

  // Free file: pricePerKb == 0 in file_stat and file_get, max_price_per_kb: 0 succeeds.
  json::object st = rpc->ok("file_stat", p({{"path", remote}, {"account", "@1"}}));
  BOOST_CHECK_EQUAL(num(st, "pricePerKb"), 0);
  json::object got = rpc->ok("file_get", p({{"path", remote}, {"account", "@1"},
                                            {"max_price_per_kb", 0}}));
  BOOST_CHECK_EQUAL(num(got, "pricePerKb"), 0);
  BOOST_CHECK_EQUAL(unb64(str(got, "data_b64")), body);

  // Set non-zero read price as owner.
  const uint64_t kPrice = 500'000;
  {
    CesFileClient ofc;
    CES_REQUIRE_OK(ofc.connect("127.0.0.1", server->_rpcBoundPort(), owner));
    uint64_t outPrice = 0;
    CES_REQUIRE_OK(ofc.setPrice(remote, kPrice, outPrice));
    BOOST_CHECK_EQUAL(outPrice, kPrice);
    ofc.disconnect();
  }

  st = rpc->ok("file_stat", p({{"path", remote}, {"account", "@1"}}));
  BOOST_CHECK_EQUAL(num(st, "pricePerKb"), static_cast<int64_t>(kPrice));

  // file_get rejects with PRICE_TOO_HIGH (pre_exec: true) when pricePerKb > cap,
  // crediting 0 readPrice to the file wallet.
  const int64_t fileBalBefore = num(st, "balance");
  rpc->err("file_get", p({{"path", remote}, {"account", "@1"}, {"max_price_per_kb", 0}}),
           "PRICE_TOO_HIGH", true);
  rpc->err("file_get", p({{"path", remote}, {"account", "@1"},
                          {"max_price_per_kb", kPrice - 1}}),
           "PRICE_TOO_HIGH", true);
  rpc->err("file_get", p({{"path", remote}, {"account", "@1"}, {"max_price_per_kb", -1}}),
           "BAD_PARAMS", true);
  const int64_t fileBalAfterReject =
      num(rpc->ok("file_stat", p({{"path", remote}, {"account", "@1"}})), "balance");
  BOOST_CHECK_LE(fileBalAfterReject, fileBalBefore);

  // Direct wire READ with maxPricePerKb proves atomic server-side enforcement
  // (TOCTOU window closed) charging 0 raw credits to caller and 0 to file wallet.
  {
    CesFileClient ffc;
    CES_REQUIRE_OK(ffc.connect("127.0.0.1", server->_rpcBoundPort(), friendKey));
    server->_drainLogic();
    const int64_t friendBefore =
        server->_l2ProgramAccountBalanceSync(friendKey.getPublicKeyAsHash());
    CesFileClient::StatInfo siBefore;
    CES_REQUIRE_OK(ffc.stat(remote, siBefore));
    const int64_t friendAfterStat =
        server->_l2ProgramAccountBalanceSync(friendKey.getPublicKeyAsHash());

    ces::Bytes out;
    minx::Hash rangeHash{};
    CES_CHECK_RC_EQ(ffc.read(remote, 0, static_cast<uint32_t>(body.size()),
                             out, rangeHash, /*maxPricePerKb=*/uint64_t{0}),
                    CES_ERROR_PRICE_TOO_HIGH);
    BOOST_CHECK(out.empty());
    server->_drainLogic();
    const int64_t friendAfterReject =
        server->_l2ProgramAccountBalanceSync(friendKey.getPublicKeyAsHash());
    BOOST_CHECK_EQUAL(friendAfterReject, friendAfterStat);
    BOOST_CHECK_LE(friendAfterReject, friendBefore);

    CesFileClient::StatInfo siAfter;
    CES_REQUIRE_OK(ffc.stat(remote, siAfter));
    BOOST_CHECK_LE(siAfter.fileBalance, siBefore.fileBalance);

    // Exact cap allows the atomic READ and credits readPrice.
    CES_REQUIRE_OK(ffc.read(remote, 0, static_cast<uint32_t>(body.size()),
                            out, rangeHash, /*maxPricePerKb=*/kPrice));
    BOOST_CHECK_EQUAL(std::string(out.begin(), out.end()), body);
    ffc.disconnect();
  }

  // file_get succeeds when cap >= pricePerKb or when max_price_per_kb is null/omitted.
  got = rpc->ok("file_get", p({{"path", remote}, {"account", "@1"},
                               {"max_price_per_kb", kPrice}}));
  BOOST_CHECK_EQUAL(num(got, "pricePerKb"), static_cast<int64_t>(kPrice));
  BOOST_CHECK_EQUAL(unb64(str(got, "data_b64")), body);
  got = rpc->ok("file_get", p({{"path", remote}, {"account", "@1"},
                               {"max_price_per_kb", nullptr}}));
  BOOST_CHECK_EQUAL(unb64(str(got, "data_b64")), body);

  // Raw wire READ trailing-bytes validation: invalid hasMax, truncated u64,
  // or extra trailing garbage must be rejected with CES_ERROR_BAD_INPUT, while
  // explicit hasMax=0 with no trailing bytes succeeds.
  {
    CesPlexClient plex;
    CES_REQUIRE_OK(plex.connect("127.0.0.1", server->_rpcBoundPort(),
                                "/ces/file/1", friendKey));
    plex.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    auto rawRead = [&](const ces::Bytes& tail) -> uint8_t {
      constexpr uint8_t kVerbRead = 0x03;
      ces::Bytes pre;
      ces::Buffer::put<uint32_t>(pre, CES_NONCELESS);
      ces::Buffer::put<uint64_t>(pre, 0);
      ces::Buffer::put<uint32_t>(pre, static_cast<uint32_t>(body.size()));
      ces::Buffer::put<uint16_t>(pre, static_cast<uint16_t>(remote.size()));
      pre.insert(pre.end(), remote.begin(), remote.end());
      pre.insert(pre.end(), tail.begin(), tail.end());
      auto env = plex.buildEnvelope(kVerbRead, pre);
      ces::Bytes resp, outBody;
      return plex.driveVerb(
          kVerbRead, env, sizeof(uint64_t) + sizeof(minx::Hash), nullptr,
          [&](const ces::Bytes& p) { return ces::Buffer::peek<uint64_t>(p.data()); },
          {}, resp, outBody);
    };
    CES_CHECK_RC_EQ(rawRead({2}), CES_ERROR_BAD_INPUT);
    CES_CHECK_RC_EQ(rawRead({0, 0xAA}), CES_ERROR_BAD_INPUT);
    CES_CHECK_RC_EQ(rawRead({1, 0, 0, 0}), CES_ERROR_BAD_INPUT);
    CES_CHECK_RC_EQ(rawRead({1, 0, 0, 0, 0, 0, 0, 0, 0, 0xBB}), CES_ERROR_BAD_INPUT);
    CES_CHECK_RC_EQ(rawRead({0}), CES_OK);
    plex.disconnect();
  }

  // Mid-download chunk 2 price hike sets DiskGet::anyRead == true and fails
  // atomically with CES_ERROR_PRICE_TOO_HIGH on chunk 2.
  {
    const std::string bigRemote = home() + "big_price_race.bin";
    std::string bigData(600 * 1024, 'Z');
    rpc->ok("file_put", p({{"path", "big_price_race.bin"},
                           {"data_b64", b64(bigData)}, {"deposit", 20'000'000}}));
    CesFileClient ofc, ffc;
    CES_REQUIRE_OK(ofc.connect("127.0.0.1", server->_rpcBoundPort(), owner));
    CES_REQUIRE_OK(ffc.connect("127.0.0.1", server->_rpcBoundPort(), friendKey));
    bool hiked = false;
    DiskGet dg = getDiskFile(
        ffc, bigRemote, bigData.size(),
        [&](const ces::Bytes&) {
          if (!hiked) {
            hiked = true;
            uint64_t outPrice = 0;
            CES_REQUIRE_OK(ofc.setPrice(bigRemote, 999'999, outPrice));
          }
          return true;
        },
        /*maxPricePerKb=*/uint64_t{0});
    CES_CHECK_RC_EQ(dg.rc, CES_ERROR_PRICE_TOO_HIGH);
    BOOST_CHECK(dg.anyRead);
    ffc.disconnect();
    ofc.disconnect();
  }
}

// lua_http proxies HTTP/1.1 over /ces/lua/1 without subprocess forks:
// cold wake, GET/POST, concurrent requests beside Main RPCs, max_response_bytes
// TOO_BIG, starved/manual/missing target errors with accurate pre_exec, legacy
// pid attach, timeout recovery, and server restart recovery.
BOOST_AUTO_TEST_CASE(LuaHttpMethodE2E) {
  const std::string httpCode = R"lua(
local bufs = {}
local release = ces.chan()
ces.conn.set_listener({
  on_data = function(conn, data)
    local id = conn.id
    local acc = (bufs[id] or "") .. data
    bufs[id] = acc
    local hdrEnd = acc:find("\r\n\r\n", 1, true)
    if not hdrEnd then return end
    local head = acc:sub(1, hdrEnd - 1)
    local rest = acc:sub(hdrEnd + 4)
    local cl = tonumber(head:match("[Cc]ontent%-[Ll]ength:%s*(%d+)")) or 0
    if #rest < cl then return end
    bufs[id] = nil
    local method, path = head:match("^(%S+)%s+(%S+)")
    if path == "/hello" then
      local b = "hello-world"
      conn:write("HTTP/1.1 200 OK\r\nContent-Length: " .. #b .. "\r\nConnection: close\r\n\r\n" .. b)
      conn:close()
    elseif path == "/echo" then
      local b = method .. ":" .. rest:sub(1, cl)
      conn:write("HTTP/1.1 200 OK\r\nContent-Length: " .. #b .. "\r\nConnection: close\r\n\r\n" .. b)
      conn:close()
    elseif path == "/big" then
      local b = string.rep("B", 65536)
      conn:write("HTTP/1.1 200 OK\r\nContent-Length: " .. #b .. "\r\nConnection: close\r\n\r\n" .. b)
      conn:close()
    elseif path == "/slow" then
      release:recv(60000)
      local b = "slow-ok"
      conn:write("HTTP/1.1 200 OK\r\nContent-Length: " .. #b .. "\r\nConnection: close\r\n\r\n" .. b)
      conn:close()
    elseif path == "/release" then
      release:send(true)
      conn:write("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
      conn:close()
    else
      conn:write("HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope")
      conn:close()
    end
  end
})
ces.run()
)lua";
  rpc->ok("file_put", p({{"path", "web.lua"}, {"data", httpCode}, {"deposit", 10'000'000}}));

  // Create two hibernated wake_on_call services (web + slowweb), one starved, one manual.
  rpc->ok("service_create", p({{"path", "web@owner"}, {"code_path", home() + "web.lua"},
                               {"deposit", 20'000'000}, {"start", false}}));
  rpc->ok("service_create", p({{"path", "slowweb@owner"}, {"code_path", home() + "web.lua"},
                               {"deposit", 20'000'000}, {"start", false}}));
  json::object stCre = rpc->ok("service_create",
                               p({{"path", "starved@owner"}, {"code_path", home() + "web.lua"},
                                  {"deposit", 20'000'000}, {"start", false}}));
  rpc->ok("service_create", p({{"path", "manual@owner"}, {"code_path", home() + "web.lua"},
                               {"deposit", 20'000'000}, {"wake_policy", "manual"},
                               {"start", false}}));

  // Drain starved@owner down to exact serviceComputeReserve().
  {
    minx::Hash prog{};
    minx::stringToHash(prog, str(stCre, "programPubkey"));
    const int64_t bal = server->_l2ProgramAccountBalanceSync(prog);
    const int64_t res = static_cast<int64_t>(server->fileHandler()->serviceComputeReserve());
    BOOST_REQUIRE_GT(bal, res);
    BOOST_REQUIRE(server->_l2DebitProgramAccountSync(prog, bal - res).ok);
  }

  // 1. Param validation errors (pre_exec: true).
  const std::string at = "localhost:" + std::to_string(port);
  rpc->err("lua_http", {{"server", at}, {"target", "web@owner"}, {"request", "GET /"}},
           "NO_WALLET", true);
  rpc->err("lua_http", p({{"request", "GET /"}}), "BAD_PARAMS", true);
  rpc->err("lua_http", p({{"target", "web@owner"}, {"pid", 1}, {"request", "GET /"}}),
           "BAD_PARAMS", true);
  rpc->err("lua_http", p({{"target", "web@owner"}}), "BAD_PARAMS", true);
  rpc->err("lua_http", p({{"target", "web@owner"}, {"request", "a"}, {"request_b64", "YQ=="}}),
           "BAD_PARAMS", true);
  rpc->err("lua_http", p({{"target", "web@owner"}, {"request", "GET /"},
                          {"max_response_bytes", 12ull * 1024 * 1024}}),
           "BAD_PARAMS", true);
  rpc->err("lua_http", p({{"target", "web@owner"}, {"request", "GET /"},
                          {"max_response_bytes", 12ull * 1024 * 1024 - 4095}}),
           "BAD_PARAMS", true);

  // 2. Cold wake + HTTP GET (request UTF-8 string).
  BOOST_CHECK_EQUAL(str(rpc->ok("service_resolve", p({{"target", "web@owner"}})), "state"),
                    "hibernated");
  json::object r = rpc->ok("lua_http", p({{"target", "web@owner"},
                                          {"request", "GET /hello HTTP/1.1\r\nHost: x\r\n\r\n"}}));
  std::string body = unb64(str(r, "response_b64"));
  BOOST_CHECK_EQUAL(num(r, "bytes"), static_cast<int64_t>(body.size()));
  BOOST_CHECK(body.find("HTTP/1.1 200 OK") != std::string::npos);
  BOOST_CHECK(body.find("hello-world") != std::string::npos);
  BOOST_CHECK_EQUAL(str(rpc->ok("service_resolve", p({{"target", "web@owner"}})), "state"),
                    "online");

  // 3. HTTP POST with binary payload via request_b64.
  const std::string binPayload("\x00\x01\xff" "post-bin", 11);
  const std::string postReq =
      "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: " +
      std::to_string(binPayload.size()) + "\r\n\r\n" + binPayload;
  r = rpc->ok("lua_http", p({{"target", "web@owner"}, {"request_b64", b64(postReq)}}));
  body = unb64(str(r, "response_b64"));
  BOOST_CHECK_EQUAL(num(r, "bytes"), static_cast<int64_t>(body.size()));
  BOOST_CHECK(body.find("POST:" + binPayload) != std::string::npos);

  // 4. Concurrent requests: a slow lua_http on slowweb@owner must NOT block
  //    fast lua_http hits on web@owner OR Main-lane service_resolve / file_stat.
  //    It ends only after /release, which goes out when the other four are done.
  // Warm slowweb@owner first, so all five requests find a program that runs.
  rpc->ok("lua_http", p({{"target", "slowweb@owner"},
                         {"request", "GET /hello HTTP/1.1\r\nHost: x\r\n\r\n"}}));
  const int64_t idSlow = rpc->request(
      "lua_http", p({{"target", "slowweb@owner"},
                     {"request", "GET /slow HTTP/1.1\r\nHost: x\r\n\r\n"}}));
  const int64_t idFast1 = rpc->request(
      "lua_http", p({{"target", "web@owner"},
                     {"request", "GET /hello HTTP/1.1\r\nHost: x\r\n\r\n"}}));
  const int64_t idFast2 = rpc->request(
      "lua_http", p({{"target", "web@owner"},
                     {"request", "GET /hello HTTP/1.1\r\nHost: x\r\n\r\n"}}));
  const int64_t idResolve = rpc->request("service_resolve", p({{"target", "web@owner"}}));
  const int64_t idStat = rpc->request("file_stat", p({{"path", "web.lua"}}));

  std::map<int64_t, json::object> results;
  auto take = [&] {
    json::object rep = rpc->next();
    BOOST_REQUIRE_MESSAGE(rep.at("ok").as_bool(), json::serialize(rep));
    const int64_t rid = rep.at("id").as_int64();
    results[rid] = std::move(rep);
  };
  for (int i = 0; i < 4; ++i) take();
  BOOST_REQUIRE(!results.count(idSlow));
  rpc->request("lua_http", p({{"target", "slowweb@owner"},
                              {"request", "GET /release HTTP/1.1\r\nHost: x\r\n\r\n"}}));
  take();
  take();
  BOOST_CHECK(unb64(str(results[idSlow].at("result").as_object(), "response_b64"))
                  .find("slow-ok") != std::string::npos);
  BOOST_CHECK(unb64(str(results[idFast1].at("result").as_object(), "response_b64"))
                  .find("hello-world") != std::string::npos);
  BOOST_CHECK(unb64(str(results[idFast2].at("result").as_object(), "response_b64"))
                  .find("hello-world") != std::string::npos);
  BOOST_CHECK(results.count(idResolve) && results.count(idStat));

  // 5. max_response_bytes exceeded -> TOO_BIG, pre_exec: false, slot stays healthy.
  rpc->err("lua_http", p({{"target", "web@owner"},
                          {"request", "GET /big HTTP/1.1\r\nHost: x\r\n\r\n"},
                          {"max_response_bytes", 1024}}),
           "TOO_BIG", false);
  r = rpc->ok("lua_http", p({{"target", "web@owner"},
                             {"request", "GET /hello HTTP/1.1\r\nHost: x\r\n\r\n"}}));
  BOOST_CHECK(unb64(str(r, "response_b64")).find("hello-world") != std::string::npos);

  // 6. Starved service (COMPUTE_FUND_TOO_LOW, pre_exec: true) and manual offline
  //    service (COMPUTE_SERVICE_OFFLINE, pre_exec: true) take 0 credits from caller.
  server->_drainLogic();
  const int64_t friendBal0 =
      server->_l2ProgramAccountBalanceSync(friendKey.getPublicKeyAsHash());
  rpc->err("lua_http", p({{"target", "starved@owner"}, {"account", "@1"},
                          {"request", "GET /hello HTTP/1.1\r\nHost: x\r\n\r\n"}}),
           "COMPUTE_FUND_TOO_LOW", true);
  rpc->err("lua_http", p({{"target", "manual@owner"}, {"account", "@1"},
                          {"request", "GET /hello HTTP/1.1\r\nHost: x\r\n\r\n"}}),
           "COMPUTE_SERVICE_OFFLINE", true);
  server->_drainLogic();
  BOOST_CHECK_EQUAL(
      server->_l2ProgramAccountBalanceSync(friendKey.getPublicKeyAsHash()),
      friendBal0);

  // 7. Missing target -> COMPUTE_INSTANCE_NOT_FOUND, pre_exec: true.
  rpc->err("lua_http", p({{"target", "nosuch@owner"},
                          {"request", "GET /hello HTTP/1.1\r\nHost: x\r\n\r\n"}}),
           "COMPUTE_INSTANCE_NOT_FOUND", true);

  // 8. Legacy pid attach via compute_spawn + missing pid.
  const int64_t spawnedPid =
      num(rpc->ok("compute_spawn", p({{"path", "web.lua"}})), "pid");
  BOOST_REQUIRE(waitInstanceListening(*server, static_cast<uint64_t>(spawnedPid)));
  // Another signer sees the instance by its pid, but not in its own list.
  BOOST_CHECK_EQUAL(num(rpc->ok("compute_stat", p({{"pid", spawnedPid}, {"account", "@1"}})), "pid"),
                    spawnedPid);
  rpc->err("compute_stat", p({{"pid", 999999}}), "COMPUTE_INSTANCE_NOT_FOUND", true);
  r = rpc->ok("lua_http", p({{"pid", spawnedPid},
                             {"request", "GET /hello HTTP/1.1\r\nHost: x\r\n\r\n"}}));
  BOOST_CHECK(unb64(str(r, "response_b64")).find("hello-world") != std::string::npos);
  rpc->ok("compute_kill", p({{"pid", spawnedPid}}));
  BOOST_REQUIRE(waitInstanceGone(*server, static_cast<uint64_t>(spawnedPid)));
  rpc->err("lua_http", p({{"pid", spawnedPid},
                          {"request", "GET /hello HTTP/1.1\r\nHost: x\r\n\r\n"}}),
           "COMPUTE_INSTANCE_NOT_FOUND", true);

  // 9. Timeout after request bytes sent -> TIMEOUT, pre_exec: false, slot recovers.
  const auto t0 = std::chrono::steady_clock::now();
  rpc->err("lua_http", p({{"target", "slowweb@owner"},
                          {"request", "GET /slow HTTP/1.1\r\nHost: x\r\n\r\n"},
                          {"timeout_ms", 300}}),
           "TIMEOUT", false);
  BOOST_CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5));
  r = rpc->ok("lua_http", p({{"target", "web@owner"},
                             {"request", "GET /hello HTTP/1.1\r\nHost: x\r\n\r\n"}}));
  BOOST_CHECK(unb64(str(r, "response_b64")).find("hello-world") != std::string::npos);

  // 10. Server restart on a new rpc_port -> lua_http recovers seamlessly.
  server->stop();
  server.reset();
  start(port);
  // _registerKeyName in RpcFixture is in-memory only; restore the name after restart.
  BOOST_REQUIRE(server->_registerKeyName(owner.getPublicKeyAsHash(), "owner"));
  r = rpc->ok("lua_http", p({{"target", "web@owner"},
                             {"request", "GET /hello HTTP/1.1\r\nHost: x\r\n\r\n"},
                             {"timeout_ms", 12000}}));
  BOOST_CHECK(unb64(str(r, "response_b64")).find("hello-world") != std::string::npos);
  // Read-only Main-lane check also reconnects Main after the no-quiet restart
  // and verifies web@owner is online again before destroying the test services.
  BOOST_CHECK_EQUAL(
      str(rpc->ok("service_resolve", p({{"target", "web@owner"}, {"timeout_ms", 2000}})),
          "state"),
      "online");

  rpc->ok("service_destroy", p({{"target", "web@owner"}}));
  rpc->ok("service_destroy", p({{"target", "slowweb@owner"}}));
  rpc->ok("service_destroy", p({{"target", "starved@owner"}}));
  rpc->ok("service_destroy", p({{"target", "manual@owner"}}));
}

// Regressions for P1 #1 (unverified server_key not cached on failed bind) and
// P1 #5 (shared TOFU across Main and LuaHttp slots, plus LuaHttp slot expansion
// never evicting Main sessions).
BOOST_AUTO_TEST_CASE(LuaHttpSecurityTofuAndPoolIsolation) {
  const std::string code = R"lua(
local gate = ces.chan()
function on_l2call() gate:close() return "open" end
ces.conn.set_listener({
  on_data = function(conn, data)
    if data:find("/slow", 1, true) then gate:recv(60000) end
    conn:write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
    conn:close()
  end
})
ces.run()
)lua";
  rpc->ok("file_put", p({{"path", "tweb.lua"}, {"data", code}, {"deposit", 10'000'000}}));
  rpc->ok("service_create", p({{"path", "tweb@owner"}, {"code_path", home() + "tweb.lua"},
                               {"deposit", 20'000'000}, {"start", true}}));

  // Second server with a different keypair for TOFU / mismatch checks.
  fs::path rogueDir = makeUniqueTempDir("cesh_rpc_lua_rogue");
  minx::Hash roguePriv;
  roguePriv.fill(0xF3);
  CesConfig rogueCfg = makeTestConfig(rogueDir, roguePriv, std::numeric_limits<uint64_t>::max());
  rogueCfg.rpcPort = 0;
  rogueCfg.rpcAutoPort = true;
  rogueCfg.cesplexMounts = {{"/ces/file/1", "builtin:file"},
                            {"/ces/lua/1", "builtin:lua"}};
  rogueCfg.cesFileStoreMaxBytes = 4ull * 1024 * 1024;
  auto rogue = std::make_unique<CesServer>(rogueCfg);
  BOOST_REQUIRE_GT(rogue->start(0), 0);
  const uint16_t rogueRpc = rogue->_rpcBoundPort();
  BOOST_REQUIRE_GT(rogueRpc, 0);
  const std::string rogueKey = minx::hashToString(rogue->_serverKeyPair().getPublicKeyAsHash());

  // 1. P1 #1: Failed bind with an explicit wrong server_key and unreachable rpc_port
  //    must NOT poison cached lua_ state or shared TOFU pins.
  rpc->ok("close_sessions", {});
  rpc->err("lua_http", p({{"target", "tweb@owner"},
                          {"request", "GET / HTTP/1.1\r\nHost: x\r\n\r\n"},
                          {"rpc_port", 1}, {"server_key", rogueKey},
                          {"timeout_ms", 200}}),
           "UNREACHABLE", true);
  // Real server call without server_key/rpc_port succeeds cleanly afterward.
  json::object okResp = rpc->ok(
      "lua_http", p({{"target", "tweb@owner"},
                     {"request", "GET / HTTP/1.1\r\nHost: x\r\n\r\n"}}));
  BOOST_CHECK(unb64(str(okResp, "response_b64")).find("200 OK") != std::string::npos);

  // 2. P1 #5 (shared TOFU): Main pins server key -> LuaHttp on a different signer
  //    targeting rogueRpc (without server_key) is rejected with SERVER_KEY_MISMATCH.
  rpc->ok("close_sessions", {});
  rpc->ok("file_stat", p({{"path", "tweb.lua"}}));
  rpc->err("lua_http", p({{"target", "tweb@owner"}, {"account", "@1"},
                          {"request", "GET / HTTP/1.1\r\nHost: x\r\n\r\n"},
                          {"rpc_port", rogueRpc}}),
           "SERVER_KEY_MISMATCH", true);

  // Reverse direction: LuaHttp pins server key -> Main on a different signer
  // targeting rogueRpc (without server_key) is rejected with SERVER_KEY_MISMATCH.
  rpc->ok("close_sessions", {});
  rpc->ok("lua_http", p({{"target", "tweb@owner"},
                         {"request", "GET / HTTP/1.1\r\nHost: x\r\n\r\n"}}));
  rpc->err("file_stat", p({{"path", home() + "tweb.lua"}, {"account", "@1"},
                           {"rpc_port", rogueRpc}}),
           "SERVER_KEY_MISMATCH", true);

  // 3. P1 #5 (pool isolation): Fill 30 Main sessions + 2 LuaHttp sessions (= 32 max),
  //    then issue a burst of 4 concurrent lua_http requests. Secondary LuaHttp slot
  //    expansion must NOT evict Main sessions or deadlock stdin.
  rpc->ok("close_sessions", {});
  std::vector<std::string> extraWallets;
  for (int i = 0; i < 30; ++i) {
    KeyPair k;
    const std::string wf = (tempDir / ("iso_w" + std::to_string(i))).string();
    std::ofstream(wf) << "00" << k.getPrivateKeyHexStr() << "\n";
    extraWallets.push_back(wf);
    rpc->ok("balance", {{"server", "localhost:" + std::to_string(port)}, {"wallet", wf}});
  }
  // Open 1st LuaHttp slot for owner (total = 31) and 1st for friend (total = 32).
  rpc->ok("lua_http", p({{"target", "tweb@owner"},
                         {"request", "GET / HTTP/1.1\r\nHost: x\r\n\r\n"}}));
  rpc->ok("lua_http", p({{"target", "tweb@owner"}, {"account", "@1"},
                         {"request", "GET / HTTP/1.1\r\nHost: x\r\n\r\n"}}));
  const size_t socketsBefore = rpc->udpSockets();
  // Fire 4 concurrent lua_http calls for owner while 30 Main sessions exist.
  std::vector<int64_t> burstIds;
  for (int i = 0; i < 4; ++i) {
    burstIds.push_back(rpc->request(
        "lua_http", p({{"target", "tweb@owner"},
                       {"request", "GET /slow HTTP/1.1\r\nHost: x\r\n\r\n"}})));
  }
  // The reader took all four while the program holds them, so it waited for no slot.
  rpc->ok("version", {});
  {
    CesComputeClient cc;
    CES_REQUIRE_OK(cc.connect("127.0.0.1", server->_rpcBoundPort(), owner));
    ces::Bytes reply;
    CES_REQUIRE_OK(cc.callByName("tweb@owner", 0, {}, reply));   // opens the gate
    cc.disconnect();
  }
  for (int i = 0; i < 4; ++i) {
    json::object rep = rpc->next();
    BOOST_REQUIRE_MESSAGE(rep.at("ok").as_bool(), json::serialize(rep));
  }
  // No Main sessions were evicted to expand owner's secondary LuaHttp slots
  // (at most friend's idle LuaHttp slot was reused, keeping total sessions <= 32).
  // Prove the oldest LRU Main session (iso_w0) is still alive and opens 0 new sockets.
  const size_t socketsAfterBurst = rpc->udpSockets();
  BOOST_CHECK_LE(socketsAfterBurst, socketsBefore + 2u);
  rpc->ok("balance", {{"server", "localhost:" + std::to_string(port)},
                      {"wallet", extraWallets[0]}});
  BOOST_CHECK_EQUAL(rpc->udpSockets(), socketsAfterBurst);
  BOOST_CHECK_EQUAL(num(rpc->ok("close_sessions", {}), "closed"), 32);

  rogue->stop();
  rogue.reset();
  boost::system::error_code ec;
  fs::remove_all(rogueDir, ec);
  rpc->ok("service_destroy", p({{"target", "tweb@owner"}}));
}

BOOST_AUTO_TEST_CASE(CasSealHeadPutAndTargetDeposit) {
  // 1. builtin_info("file") advertises cas, head, and depositTarget.
  json::object fi = rpc->ok("builtin_info", p({{"name", "file"}}));
  BOOST_CHECK_EQUAL(str(fi, "cas"), "1");
  BOOST_CHECK_EQUAL(str(fi, "head"), "1");
  BOOST_CHECK_EQUAL(str(fi, "depositTarget"), "1");
  BOOST_CHECK_EQUAL(str(fi, "maxSealBytes"), "16777216");

  // 2. Direct file_put to /p/cas/ or /p/key/ fails closed with BAD_NAME.
  rpc->err("file_put", p({{"path", "/p/cas/squat"}, {"data", "junk"}, {"deposit", 2000000}}),
           "BAD_NAME", true);
  rpc->err("file_put", p({{"path", "/p/key/squat"}, {"data", "junk"}, {"deposit", 2000000}}),
           "BAD_NAME", true);

  // 3. Stage + file_seal promotes atomically to ownerless /p/cas/<sha256>.
  const std::string body = "hello ownerless cas world";
  const std::string wantSha = minx::hashToString(
      ces::sha256(reinterpret_cast<const uint8_t*>(body.data()), body.size()));
  const std::string stage1 = home() + "stage_cas_1.bin";
  rpc->ok("file_put", p({{"path", stage1}, {"data", body}, {"deposit", 4000000}}));
  json::object s1 = rpc->ok("file_seal", p({{"path", stage1}}));
  BOOST_CHECK_EQUAL(str(s1, "remote"), "/p/cas/" + wantSha);
  BOOST_CHECK_EQUAL(str(s1, "sha256"), wantSha);
  BOOST_CHECK(!s1.at("deduplicated").as_bool());
  const int64_t bal1 = num(s1, "balance");
  BOOST_CHECK_GT(bal1, 0);

  // Staging file was deleted; CAS entry is ownerless and cannot be deleted.
  rpc->err("file_stat", p({{"path", stage1}}), "FILE_NOT_FOUND", true);
  json::object st = rpc->ok("file_stat", p({{"path", "/p/cas/" + wantSha}}));
  BOOST_CHECK_EQUAL(str(st, "owner"), std::string(64, '0'));
  BOOST_CHECK_EQUAL(num(st, "pricePerKb"), 0);
  rpc->err("file_delete", p({{"path", "/p/cas/" + wantSha}}), "NOT_OWNER", true);

  // 4. Friend seals identical content -> deduplicates & merges staging balance.
  const std::string stage2 = "/h/" + friendKey.getPublicKeyHexStr() + "/stage_cas_2.bin";
  rpc->ok("file_put", p({{"account", "@1"}, {"path", stage2}, {"data", body}, {"deposit", 3000000}}));
  json::object s2 = rpc->ok("file_seal", p({{"account", "@1"}, {"path", stage2}}));
  BOOST_CHECK_EQUAL(str(s2, "remote"), "/p/cas/" + wantSha);
  BOOST_CHECK(s2.at("deduplicated").as_bool());
  BOOST_CHECK_GT(num(s2, "balance"), bal1);
  rpc->err("file_stat", p({{"account", "@1"}, {"path", stage2}}), "FILE_NOT_FOUND", true);

  // 5. file_deposit with target_balance caps deposit at target.
  const int64_t target = num(s2, "balance") + 2000000;
  json::object td1 = rpc->ok("file_deposit", p({{"account", "@1"},
                                                {"path", "/p/cas/" + wantSha},
                                                {"amount", 10000000},
                                                {"target_balance", target}}));
  BOOST_CHECK_LE(num(td1, "balance"), target);
  BOOST_CHECK_GE(num(td1, "balance"), target - 100000);
  const int64_t afterTd1 = num(td1, "balance");
  json::object td2 = rpc->ok("file_deposit", p({{"account", "@1"},
                                                {"path", "/p/cas/" + wantSha},
                                                {"amount", 10000000},
                                                {"target_balance", target}}));
  BOOST_CHECK_LE(num(td2, "balance"), afterTd1);

  // 6. Signed mutable head /p/key/<owner_pub>/profile submitted by friend (@1)!
  auto signHead = [&](const KeyPair& kp, const std::string& label, uint64_t seqMs,
                      const std::string& pl) -> std::string {
    const std::string pubHex = kp.getPublicKeyHexStr();
    const std::string shaHex = minx::hashToString(
        ces::sha256(reinterpret_cast<const uint8_t*>(pl.data()), pl.size()));
    const std::string canon = "CESH1|" + pubHex + "|" + label + "|" +
                              std::to_string(seqMs) + "|" + shaHex;
    auto sig = kp.signData(canon.data(), canon.size());
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(sig.size() * 2);
    for (uint8_t b : sig) {
      out.push_back(kHex[b >> 4]);
      out.push_back(kHex[b & 0xF]);
    }
    return out;
  };

  const uint64_t nowMs = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::system_clock::now().time_since_epoch()).count());
  const std::string headPath = "/p/key/" + owner.getPublicKeyHexStr() + "/profile";
  const std::string pl1 = "{\"servers\":[\"a.example:53830\"]}";
  const std::string sig1 = signHead(owner, "profile", nowMs, pl1);

  // Invalid signature (signed by wrong key) fails with BAD_INPUT.
  const std::string badSig = signHead(friendKey, "profile", nowMs, pl1);
  rpc->err("file_head_put", p({{"account", "@1"}, {"path", headPath}, {"seq_ms", nowMs},
                               {"deposit", 2000000}, {"sig", badSig}, {"data", pl1}}),
           "BAD_INPUT", true);

  // Future timestamp > 24h ahead fails with BAD_INPUT.
  const uint64_t farFuture = nowMs + 100'000'000ULL;
  rpc->err("file_head_put", p({{"account", "@1"}, {"path", headPath}, {"seq_ms", farFuture},
                               {"deposit", 2000000},
                               {"sig", signHead(owner, "profile", farFuture, pl1)},
                               {"data", pl1}}),
           "BAD_INPUT", true);

  // Third party (@1) carries and funds owner's signed head cleanly!
  json::object h1 = rpc->ok("file_head_put", p({{"account", "@1"}, {"path", headPath},
                                                {"seq_ms", nowMs}, {"deposit", 3000000},
                                                {"sig", sig1}, {"data", pl1}}));
  BOOST_CHECK(h1.at("updated").as_bool());
  BOOST_CHECK_EQUAL(static_cast<uint64_t>(num(h1, "seq_ms")), nowMs);

  // Head is readable via ordinary file_get as a self-verifying JSON envelope.
  json::object hg = rpc->ok("file_get", p({{"path", headPath}}));
  BOOST_CHECK_EQUAL(str(hg, "owner"), std::string(64, '0'));
  json::object env = json::parse(unb64(str(hg, "data_b64"))).as_object();
  BOOST_CHECK_EQUAL(str(env, "pubkey"), owner.getPublicKeyHexStr());
  BOOST_CHECK_EQUAL(str(env, "label"), "profile");
  BOOST_CHECK_EQUAL(unb64(str(env, "payload_b64")), pl1);
  BOOST_CHECK_EQUAL(str(env, "sig"), sig1);

  // Equal head -> idempotent updated=false.
  json::object hSame = rpc->ok("file_head_put", p({{"account", "@1"}, {"path", headPath},
                                                   {"seq_ms", nowMs}, {"deposit", 1000000},
                                                   {"target_balance", 5000000},
                                                   {"sig", sig1}, {"data", pl1}}));
  BOOST_CHECK(!hSame.at("updated").as_bool());

  // Older seq_ms -> rejected with STALE_HEAD.
  const uint64_t olderMs = nowMs - 1000;
  rpc->err("file_head_put", p({{"path", headPath}, {"seq_ms", olderMs}, {"deposit", 1000000},
                               {"sig", signHead(owner, "profile", olderMs, pl1)},
                               {"data", pl1}}),
           "STALE_HEAD", true);

  // Newer seq_ms -> updated=true!
  const uint64_t newerMs = nowMs + 1000;
  const std::string pl2 = "{\"servers\":[\"b.example:53830\"]}";
  json::object h2 = rpc->ok("file_head_put", p({{"path", headPath}, {"seq_ms", newerMs},
                                                {"deposit", 1000000},
                                                {"sig", signHead(owner, "profile", newerMs, pl2)},
                                                {"data", pl2}}));
  BOOST_CHECK(h2.at("updated").as_bool());
  json::object hg2 = rpc->ok("file_get", p({{"path", headPath}}));
  json::object env2 = json::parse(unb64(str(hg2, "data_b64"))).as_object();
  BOOST_CHECK_EQUAL(unb64(str(env2, "payload_b64")), pl2);

  // 7. Missing seq_ms on file_head_put fails closed with BAD_PARAMS.
  rpc->err("file_head_put", p({{"path", headPath}, {"deposit", 1000000},
                               {"sig", sig1}, {"data", pl1}}),
           "BAD_PARAMS", true);

  // 8. Brand-new head with target_balance caps deposit at target_balance (no overcharge).
  const std::string capHead = "/p/key/" + owner.getPublicKeyHexStr() + "/capped";
  json::object hCap = rpc->ok("file_head_put", p({
      {"path", capHead}, {"seq_ms", nowMs},
      {"deposit", 50'000'000}, {"target_balance", 3'000'000},
      {"sig", signHead(owner, "capped", nowMs, pl1)}, {"data", pl1}}));
  BOOST_CHECK(hCap.at("updated").as_bool());
  BOOST_CHECK_LE(num(hCap, "balance"), 3'000'000);
  BOOST_CHECK_GE(num(hCap, "balance"), 2'500'000);

  // 9. Target-capped deposit rescues an overdue file instead of deleting it first.
  {
    const std::string saveBody(1000, 'R');   // it owes 1000 credits for each day
    const std::string saveStage = home() + "overdue_stage.bin";
    rpc->ok("file_put", p({{"path", saveStage}, {"data", saveBody}, {"deposit", 50'000'000}}));
    json::object sealed = rpc->ok("file_seal", p({{"path", saveStage}}));
    const std::string saveCas = str(sealed, "remote");
    std::array<uint8_t, 32> progPk{};
    BOOST_REQUIRE(server->fileHandler()->readProgramPubkey(saveCas, progPk));
    server->_drainLogic();
    const int64_t curBal = server->_l2ProgramAccountBalanceSync(progPk);
    BOOST_REQUIRE_GT(curBal, 1);
    BOOST_REQUIRE(server->_l2DebitProgramAccountSync(progPk, curBal - 1).ok);
    ageFile(saveCas, 10);
    json::object saved = rpc->ok("file_deposit", p({
        {"path", saveCas}, {"amount", 5'000'000}, {"target_balance", 2'000'000}}));
    BOOST_CHECK_LE(num(saved, "balance"), 2'000'000);
    BOOST_CHECK_GE(num(saved, "balance"), 1'900'000);
    // File survived and is still readable!
    BOOST_CHECK_EQUAL(unb64(str(rpc->ok("file_get", p({{"path", saveCas}})), "data_b64")),
                      saveBody);
  }

  // 10. Equal-head (deposit=0) and STALE_HEAD persist rent advance (no double-charge).
  {
    const std::string rHead = "/p/key/" + owner.getPublicKeyHexStr() + "/renthead";
    const std::string rSig = signHead(owner, "renthead", nowMs, pl1);
    rpc->ok("file_head_put", p({{"path", rHead}, {"seq_ms", nowMs}, {"deposit", 5'000'000},
                                {"sig", rSig}, {"data", pl1}}));
    auto balance = [&] { return num(rpc->ok("file_stat", p({{"path", rHead}})), "balance"); };
    // The rent of 100 days falls due before each put, and only one charge takes it. A
    // file pays for its bytes and for the 4 KiB of its sidecar.
    const int64_t rent = (num(rpc->ok("file_stat", p({{"path", rHead}})), "size") + 4096) * 100;
    int64_t before = balance();
    ageFile(rHead, 100);
    json::object eqRes = rpc->ok("file_head_put", p({
        {"path", rHead}, {"seq_ms", nowMs}, {"deposit", 0},
        {"sig", rSig}, {"data", pl1}}));
    BOOST_CHECK_LE(num(eqRes, "balance"), before - rent);
    BOOST_CHECK_GT(balance(), before - 2 * rent);

    before = balance();
    ageFile(rHead, 100);
    const uint64_t staleSeq = nowMs - 500;
    rpc->err("file_head_put", p({
        {"path", rHead}, {"seq_ms", staleSeq}, {"deposit", 0},
        {"sig", signHead(owner, "renthead", staleSeq, pl1)}, {"data", pl1}}),
        "STALE_HEAD", true);
    const int64_t after = balance();
    BOOST_CHECK_LE(after, before - rent);
    BOOST_CHECK_GT(after, before - 2 * rent);
  }

  // 11. Quarantined /p/cas/ and /p/key/ return QUARANTINED (never masked as NOT_FOUND),
  //     while ordinary /p/site/ still returns FILE_NOT_FOUND.
  {
    const std::string ordPath = "/p/site/ordinary_q.txt";
    rpc->ok("file_put", p({{"path", ordPath}, {"data", "hello"}, {"deposit", 2'000'000}}));
    BOOST_REQUIRE(server->fileHandler()->quarantineFile(ordPath, "policy", "test"));
    rpc->err("file_stat", p({{"path", ordPath}}), "FILE_NOT_FOUND", true);
    rpc->err("file_deposit", p({{"path", ordPath}, {"amount", 100000}}), "FILE_NOT_FOUND", true);

    const std::string casPath = "/p/cas/" + wantSha;
    BOOST_REQUIRE(server->fileHandler()->quarantineFile(casPath, "policy", "test"));
    rpc->err("file_stat", p({{"path", casPath}}), "QUARANTINED", true);
    rpc->err("file_deposit", p({{"path", casPath}, {"amount", 100000}}), "QUARANTINED", true);
    const std::string stageQ = home() + "stage_cas_q.bin";
    rpc->ok("file_put", p({{"path", stageQ}, {"data", body}, {"deposit", 2'000'000}}));
    rpc->err("file_seal", p({{"path", stageQ}}), "QUARANTINED", true);

    BOOST_REQUIRE(server->fileHandler()->quarantineFile(headPath, "policy", "test"));
    rpc->err("file_stat", p({{"path", headPath}}), "QUARANTINED", true);
    rpc->err("file_head_put", p({
        {"path", headPath}, {"seq_ms", newerMs + 5000}, {"deposit", 1000000},
        {"sig", signHead(owner, "profile", newerMs + 5000, pl2)}, {"data", pl2}}),
        "QUARANTINED", true);
  }

  // 12. Underfunded new head fails with INSUFFICIENT_BALANCE before creating
  //     any /p/key/<pub>/ directory on disk and bills feeQuery.
  {
    KeyPair fresh;
    const std::string freshPath = "/p/key/" + fresh.getPublicKeyHexStr() + "/spam";
    server->fileHandler()->_testPinRentBp(10000);
    server->_drainLogic();
    const int64_t balBefore =
        server->_l2ProgramAccountBalanceSync(owner.getPublicKeyAsHash());
    rpc->err("file_head_put", p({
        {"path", freshPath}, {"seq_ms", nowMs}, {"deposit", 0},
        {"sig", signHead(fresh, "spam", nowMs, pl1)}, {"data", pl1}}),
        "INSUFFICIENT_BALANCE", true);
    server->fileHandler()->_testPinRentBp(0);
    server->_drainLogic();
    const int64_t balAfter =
        server->_l2ProgramAccountBalanceSync(owner.getPublicKeyAsHash());
    BOOST_CHECK_LT(balAfter, balBefore);
    const fs::path pubDir = fs::path(server->_config().cesFileStoreDir) / "p" / "key" / fresh.getPublicKeyHexStr();
    BOOST_CHECK(!fs::exists(pubDir));
  }

  // 13. Target deposit that cannot cover overdue rent rejects with INSUFFICIENT_BALANCE
  //     without debiting caller's deposit.
  {
    const std::string odBody(1000, 'O');
    const std::string odStage = home() + "overdue_short.bin";
    rpc->ok("file_put", p({{"path", odStage}, {"data", odBody}, {"deposit", 50'000'000}}));
    json::object sealed = rpc->ok("file_seal", p({{"path", odStage}}));
    const std::string odCas = str(sealed, "remote");
    std::array<uint8_t, 32> progPk{};
    BOOST_REQUIRE(server->fileHandler()->readProgramPubkey(odCas, progPk));
    server->_drainLogic();
    const int64_t curBal = server->_l2ProgramAccountBalanceSync(progPk);
    BOOST_REQUIRE_GT(curBal, 1);
    BOOST_REQUIRE(server->_l2DebitProgramAccountSync(progPk, curBal - 1).ok);
    ageFile(odCas, 10);
    rpc->err("file_deposit", p({
        {"path", odCas}, {"amount", 2}, {"target_balance", 1000}}),
        "INSUFFICIENT_BALANCE", true);
    BOOST_CHECK_EQUAL(server->_l2ProgramAccountBalanceSync(progPk), 1);
  }

  // 14. Caller specifying a huge deposit that exceeds their own balance fails
  //     BEFORE creating /p/key/<pub>/ directory or writing temp files, billing feeQuery.
  {
    KeyPair brokeHead;
    const std::string bhPath = "/p/key/" + brokeHead.getPublicKeyHexStr() + "/huge";
    server->_drainLogic();
    const int64_t balBefore =
        server->_l2ProgramAccountBalanceSync(owner.getPublicKeyAsHash());
    BOOST_REQUIRE_GT(balBefore, 0);
    rpc->err("file_head_put", p({
        {"path", bhPath}, {"seq_ms", nowMs},
        {"deposit", static_cast<uint64_t>(balBefore) + 100'000'000ULL},
        {"sig", signHead(brokeHead, "huge", nowMs, pl1)}, {"data", pl1}}),
        "INSUFFICIENT_BALANCE", true);
    server->_drainLogic();
    const int64_t balAfter =
        server->_l2ProgramAccountBalanceSync(owner.getPublicKeyAsHash());
    BOOST_CHECK_LT(balAfter, balBefore);
    const fs::path pubDir = fs::path(server->_config().cesFileStoreDir) / "p" / "key" / brokeHead.getPublicKeyHexStr();
    BOOST_CHECK(!fs::exists(pubDir));
  }

  // 15. Unquarantining a rent-expired 0-byte reserved CAS stub removes the stub
  //     cleanly so the CAS path can be sealed fresh instead of returning a broken 0-byte file.
  {
    const std::string uqBody = "reclaimable-quarantined-cas-body";
    const std::string uqSha = minx::hashToString(
        ces::sha256(reinterpret_cast<const uint8_t*>(uqBody.data()), uqBody.size()));
    const std::string uqStage = home() + "uq_stage.bin";
    rpc->ok("file_put", p({{"path", uqStage}, {"data", uqBody}, {"deposit", 4'000'000}}));
    json::object uqSealed = rpc->ok("file_seal", p({{"path", uqStage}}));
    const std::string uqCas = str(uqSealed, "remote");
    BOOST_REQUIRE_EQUAL(uqCas, "/p/cas/" + uqSha);
    BOOST_REQUIRE(server->fileHandler()->quarantineFile(uqCas, "policy", "test"));
    // Simulate rent-expiry stripping content while quarantine tombstone remained:
    // truncate content to 0 bytes so it matches a rent-expired reserved stub.
    const fs::path contentFile = fs::path(server->_config().cesFileStoreDir) / "p" / "cas" / uqSha;
    BOOST_REQUIRE(fs::exists(contentFile));
    fs::remove(contentFile);
    BOOST_REQUIRE(server->fileHandler()->unquarantineFile(uqCas));
    rpc->err("file_stat", p({{"path", uqCas}}), "FILE_NOT_FOUND", true);
    // Re-sealing the same content succeeds cleanly now that the stub was removed.
    const std::string uqStage2 = home() + "uq_stage2.bin";
    rpc->ok("file_put", p({{"path", uqStage2}, {"data", uqBody}, {"deposit", 4'000'000}}));
    json::object uqSealed2 = rpc->ok("file_seal", p({{"path", uqStage2}}));
    BOOST_CHECK_EQUAL(str(uqSealed2, "remote"), uqCas);
    BOOST_CHECK_EQUAL(unb64(str(rpc->ok("file_get", p({{"path", uqCas}})), "data_b64")), uqBody);
  }
}

// A read of a file with a price that is answered late is paid one time.
BOOST_AUTO_TEST_CASE(ALateReadOfAPricedFileIsPaidOneTime) {
  const std::string remote = home() + "late.txt";
  const int64_t kPrice = 500'000;
  rpc->ok("file_put", p({{"path", "late.txt"}, {"data", "one KB or less"}, {"deposit", 10'000'000}}));
  {
    CesFileClient fc;
    CES_REQUIRE_OK(fc.connect("127.0.0.1", server->_rpcBoundPort(), owner));
    uint64_t price = 0;
    CES_REQUIRE_OK(fc.setPrice(remote, kPrice, price));
    fc.disconnect();
  }
  auto left = [&] { return server->_l2ProgramAccountBalanceSync(friendKey.getPublicKeyAsHash()); };

  rpc->ok("file_stat", p({{"path", remote}, {"account", "@1"}}));   // the connection is open
  // The ledger must stop after the state query paid its fee and before the read
  // pays. When the read paid first, it does not stop, and the test tries again.
  for (int i = 0; i < 50; ++i) {
    const int64_t before = left();
    std::atomic<bool> answered{false};
    bool inTime = false;
    std::thread stop([&] {
      while (left() == before && !answered) std::this_thread::yield();
      server->_l2Transact([&](LedgerTxn& t) {
        inTime = !answered && t.balance(friendKey.getPublicKeyAsHash()) > before - kPrice;
        // A read that can run again gets a quarter of the time, so stop for longer.
        if (inTime) std::this_thread::sleep_for(std::chrono::milliseconds(50));
      });
    });
    const json::object r = rpc->call("file_get", p({{"path", remote}, {"account", "@1"},
                                                    {"timeout_ms", 120}}));
    answered = true;
    stop.join();
    server->_drainLogic();
    BOOST_CHECK_MESSAGE(before - left() < 2 * kPrice, json::serialize(r));
    if (inTime) return;
  }
  BOOST_ERROR("the ledger never stopped between the state query and the read");
}

// A put on a name that another key has pays nothing into the file of that key.
BOOST_AUTO_TEST_CASE(APutOnTheFileOfAnotherKeyPaysNothing) {
  auto balanceOf = [&](const KeyPair& k) {
    server->_drainLogic();
    return server->_l2ProgramAccountBalanceSync(k.getPublicKeyAsHash());
  };
  rpc->ok("file_put", p({{"path", "/p/taken.txt"}, {"data", "mine"}, {"deposit", 5'000'000}}));
  const int64_t file = num(rpc->ok("file_stat", p({{"path", "/p/taken.txt"}})), "balance");
  const int64_t before = balanceOf(friendKey);
  rpc->err("file_put", p({{"path", "/p/taken.txt"}, {"data", "a longer text"}, {"account", "@1"},
                          {"deposit", 1'000'000'000}}),
           "NOT_OWNER", true);
  BOOST_CHECK_GT(balanceOf(friendKey), before - 1'000'000);   // query fees only
  BOOST_CHECK_LE(num(rpc->ok("file_stat", p({{"path", "/p/taken.txt"}})), "balance"), file);

  // The owner still can.
  rpc->ok("file_put", p({{"path", "/p/taken.txt"}, {"data", "a longer text"},
                         {"deposit", 5'000'000}}));
}

// A server that started a short time ago takes no solutions yet. `mine` says so at
// once. Nothing was sent, so the request can come again.
BOOST_AUTO_TEST_CASE(MineSaysThatTheServerTakesNothingYet) {
  server->stop();
  server.reset();
  cfg.powDelaySecs = 7500;
  start(port);
  server->_testClaimPoWEngine();
  rpc->err("mine", p({{"cache_only", true}}), "UNTIMELY", true);
}

// The time of a `mine` request also ends the wait for the RandomX engine.
BOOST_AUTO_TEST_CASE(MineStopsAtItsTimeBeforeTheEngineIsReady) {
  server->_testClaimPoWEngine();   // the engine that takes seconds to start is the one of cesh
  rpc->ok("balance", p());   // the process is up
  const auto t0 = std::chrono::steady_clock::now();
  rpc->err("mine", p({{"cache_only", true}, {"timeout_ms", 50}}), "TIMEOUT", true);
  BOOST_CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(2));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(LuaHttpClientTests)

// A start that failed leaves nothing half made, so the next request starts again.
BOOST_AUTO_TEST_CASE(AStartThatFailedCanBeRepeated) {
  // On the heap: before the fix a thread stays in exchange() for ever.
  auto client = std::make_shared<ces::rpc::LuaHttpClient>();
  rlimit old{};
  BOOST_REQUIRE_EQUAL(::getrlimit(RLIMIT_NOFILE, &old), 0);
  const int lowest = ::dup(0);   // the lowest free descriptor
  BOOST_REQUIRE_GE(lowest, 0);
  ::close(lowest);
  const rlimit none{static_cast<rlim_t>(lowest), old.rlim_max};
  BOOST_REQUIRE_EQUAL(::setrlimit(RLIMIT_NOFILE, &none), 0);
  std::string err;
  try {
    err = client->ensureStarted("::1", 9);
  } catch (const std::exception& e) {
    err = e.what();
  }
  BOOST_REQUIRE_EQUAL(::setrlimit(RLIMIT_NOFILE, &old), 0);
  BOOST_CHECK(!err.empty());

  // Nothing answers at that port, so the request ends at its bind deadline.
  BOOST_CHECK_EQUAL(client->ensureStarted("::1", 9), "");
  auto done = std::make_shared<std::promise<bool>>();
  auto fut = done->get_future();
  std::thread([client, done] {
    ces::rpc::LuaHttpRequest req;
    req.target = "x@y";
    req.bindDeadline = std::chrono::steady_clock::now();
    req.deadline = req.bindDeadline + std::chrono::minutes(1);
    done->set_value(client->exchange(KeyPair(), std::nullopt, req).bindFailed);
    client->close();
  }).detach();
  BOOST_REQUIRE(fut.wait_for(std::chrono::seconds(10)) == std::future_status::ready);
  BOOST_CHECK(fut.get());
}

BOOST_AUTO_TEST_SUITE_END()
