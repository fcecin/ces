// LuaDialer, which dials programs from this process, and the fixture of
// test_loadable.cpp and test_vs1.cpp, a server with the file, compute and lua
// mounts and the real cesluajitd.

#pragma once

#include "test_common.h"
#include "test_compute_wait.h"
#include "test_e2e_common.h"

#include <ces/buffer.h>
#include <ces/cesplex/bind_client.h>
#include <ces/cesplex/wire.h>
#include <ces/keys.h>
#include <ces/l2/compute_client.h>
#include <ces/l2/compute_lua_handler.h>
#include <ces/l2/file_client.h>
#include <ces/server.h>
#include <ces/types.h>
#include <ces/util/sync_call.h>

#include <minx/minx.h>
#include <minx/rudp/rudp.h>
#include <minx/rudp/rudp_stream.h>
#include <minx/stdext.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>
#include <boost/test/unit_test.hpp>

#include <array>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <fstream>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace ces {

// Dials programs over /ces/lua/1 from this process, as `cesh dial` does. Its
// connections share one socket, so the end of each one goes out. A server takes 8
// of them at a time.
class LuaDialer {
public:
  // One connection. The public functions run on any thread but the one of the socket.
  class Conn : public std::enable_shared_from_this<Conn> {
  public:
    explicit Conn(boost::asio::io_context& io) : io_(io) {}

    // The answer to the ATTACH.
    uint8_t status() {
      std::unique_lock<std::mutex> lk(mx_);
      cv_.wait_for(lk, kTestWaitLimit, [&] { return answered_; });
      return status_;
    }
    // The opening bytes of the program. Read them after status().
    const std::string& greeting() const { return greeting_; }

    // Send `bytes`. They wait for the answer to the ATTACH.
    void send(const std::string& bytes) {
      auto b = std::make_shared<ces::Bytes>(bytes.begin(), bytes.end());
      boost::asio::post(io_, [self = shared_from_this(), b] {
        self->out_.push_back(b);
        self->write();
      });
    }

    // What came so far.
    std::string got() {
      std::lock_guard<std::mutex> lk(mx_);
      return got_;
    }
    bool ended() {
      std::lock_guard<std::mutex> lk(mx_);
      return ended_;
    }
    // Wait until `enough` takes what came. False when the connection ends first.
    bool waitFor(const std::function<bool(const std::string&)>& enough) {
      std::unique_lock<std::mutex> lk(mx_);
      bool ok = false;
      cv_.wait_for(lk, kTestWaitLimit, [&] { return (ok = enough(got_)) || ended_; });
      return ok;
    }
    // All that came, when the other side ended the connection.
    std::string untilEnd() {
      std::unique_lock<std::mutex> lk(mx_);
      const bool over = cv_.wait_for(lk, kTestWaitLimit, [&] { return ended_; });
      BOOST_CHECK_MESSAGE(over, "the connection did not end");
      return got_;
    }

    void close() {
      boost::asio::post(io_, [self = shared_from_this()] {
        if (self->stream_) self->stream_->close();
      });
    }

  private:
    friend class LuaDialer;

    // The functions below run on the thread of the socket.
    void attach(const KeyPair& who, uint8_t verb, const ces::Bytes& pre) {
      asyncClientBind(stream_, "/ces/lua/1", who, std::nullopt,
        [self = shared_from_this(), who, verb, pre](BindError err, ServerHello,
                                                    BindDigest bind) {
          if (err != BindError::None) {
            self->answer(CES_ERROR_PROTO_REJECTED);
            return;
          }
          const Signature sig =
            signPerOp(who, verb, std::span<const uint8_t>(pre.data(), pre.size()), bind);
          auto wire = std::make_shared<ces::Bytes>();   // [verb][u32 size][pre][sig]
          wire->push_back(verb);
          ces::Buffer::put<uint32_t>(*wire, static_cast<uint32_t>(pre.size()));
          wire->insert(wire->end(), pre.begin(), pre.end());
          wire->insert(wire->end(), sig.begin(), sig.end());
          boost::asio::async_write(*self->stream_, boost::asio::buffer(*wire),
            [wire](const boost::system::error_code&, std::size_t) {});
          self->readStatus();
        });
    }

    void readStatus() {
      auto st = std::make_shared<std::array<uint8_t, 1>>();
      boost::asio::async_read(*stream_, boost::asio::buffer(*st),
        [self = shared_from_this(), st](const boost::system::error_code& ec, std::size_t) {
          const uint8_t status = ec ? static_cast<uint8_t>(CES_ERROR_INTERNAL) : (*st)[0];
          if (status != CES_OK) self->answer(status);
          else self->readGreeting();
        });
    }

    void readGreeting() {
      auto head = std::make_shared<std::array<uint8_t, 12>>();   // [u64 conn_id][u32 size]
      boost::asio::async_read(*stream_, boost::asio::buffer(*head),
        [self = shared_from_this(), head](const boost::system::error_code& ec, std::size_t) {
          if (ec) { self->answer(CES_ERROR_INTERNAL); return; }
          const uint32_t n = ces::Buffer::peek<uint32_t>(head->data() + 8);
          auto rest = std::make_shared<ces::Bytes>(n + CES_PLEX_RESP_TRAILER_SIZE);
          boost::asio::async_read(*self->stream_, boost::asio::buffer(*rest),
            [self, rest, n](const boost::system::error_code& ec2, std::size_t) {
              if (ec2) { self->answer(CES_ERROR_INTERNAL); return; }
              self->greeting_.assign(rest->begin(), rest->begin() + n);
              self->answer(CES_OK);
              self->read();
            });
        });
    }

    void answer(uint8_t status) {
      if (status != CES_OK) stream_->close();
      {
        std::lock_guard<std::mutex> lk(mx_);
        status_ = status;
        answered_ = true;
        ended_ = status != CES_OK;
      }
      cv_.notify_all();
      ready_ = status == CES_OK;
      write();
    }

    void write() {
      if (!ready_ || writing_ || out_.empty()) return;
      writing_ = true;
      auto b = out_.front();
      out_.pop_front();
      boost::asio::async_write(*stream_, boost::asio::buffer(*b),
        [self = shared_from_this(), b](const boost::system::error_code& ec, std::size_t) {
          self->writing_ = false;
          if (!ec) self->write();
        });
    }

    void read() {
      stream_->async_read_some(boost::asio::buffer(in_),
        [self = shared_from_this()](const boost::system::error_code& ec, std::size_t n) {
          {
            std::lock_guard<std::mutex> lk(self->mx_);
            if (ec) self->ended_ = true;
            else self->got_.append(self->in_.data(), n);
          }
          self->cv_.notify_all();
          if (!ec) self->read();
        });
    }

    boost::asio::io_context& io_;
    std::shared_ptr<minx::RudpStream> stream_;
    std::array<char, 4096> in_{};
    std::deque<std::shared_ptr<ces::Bytes>> out_;
    bool ready_ = false;
    bool writing_ = false;
    std::string greeting_;

    std::mutex mx_;   // for the members below
    std::condition_variable cv_;
    uint8_t status_ = CES_ERROR_TIMEOUT;
    bool answered_ = false;
    bool ended_ = false;
    std::string got_;
  };

  LuaDialer() {
    minx::MinxConfig mc{};
    mc.instanceName = "luadial";
    mc.randomXVMsToKeep = 0;
    mc.randomXInitThreads = 0;
    mc.trustLoopback = true;
    mc.recvBuffersSize = 1024;   // the defaults are sized for a server
    mc.spamFilterWidth = 1024;
    minx_ = std::make_unique<minx::Minx>(&listener_, mc);
    sender_.out = minx_.get();
    minx::RudpConfig rc{};
    rc.maxChannelsPerPeer = 16;
    rc.baseTickInterval = std::chrono::milliseconds(1);
    rc.clock = getMonotonicMicros;
    rudp_ = std::make_unique<minx::Rudp>(&sender_, rc);
    minx::MinxStdExtensions ext;
    ext.registerExtension(minx::Rudp::KEY_V0,
      [this](const minx::SockAddr& from, uint64_t key, const minx::Bytes& b) {
        rudp_->onPacket(from, key, b, getMonotonicMicros());
      });
    minx_->setExtensionHandler(std::move(ext).build());
    if (minx_->openSocket(boost::asio::ip::address_v6::any(), 0, netIO_, taskIO_) == 0)
      throw std::runtime_error("LuaDialer: no UDP socket");
    netThread_ = std::thread([this] { netIO_.run(); });
    taskThread_ = std::thread([this] { taskIO_.run(); });
    boost::asio::post(taskIO_, [this] { tick(); });
  }

  ~LuaDialer() {
    runSync(taskIO_.get_executor(), [this] {
      timer_.cancel();
      for (const auto& w : conns_)
        if (auto c = w.lock()) c->stream_->close();
    });
    // The ends of the connections go out before the socket closes.
    for (int i = 0; i < 2; ++i) runSync(netIO_.get_executor(), [] {});
    minx_->closeSocket(false);
    netIO_.stop();
    taskIO_.stop();
    netThread_.join();
    taskThread_.join();
  }

  LuaDialer(const LuaDialer&) = delete;
  LuaDialer& operator=(const LuaDialer&) = delete;

  // Dial the instance `pid`, or a service by its name, at the rpc port `port`.
  std::shared_ptr<Conn> dial(const KeyPair& who, uint16_t port, uint64_t pid) {
    ces::Bytes pre;
    ces::Buffer::put<uint64_t>(pre, pid);
    return open(who, port, /*ATTACH*/ 0x01, std::move(pre));
  }
  std::shared_ptr<Conn> dial(const KeyPair& who, uint16_t port, const std::string& target) {
    ces::Bytes pre;
    ces::Buffer::put<uint16_t>(pre, static_cast<uint16_t>(target.size()));
    pre.insert(pre.end(), target.begin(), target.end());
    return open(who, port, /*ATTACH_BY_NAME*/ 0x02, std::move(pre));
  }

private:
  struct Listener : minx::MinxListener {};
  struct Sender : minx::Rudp::Listener {
    minx::Minx* out = nullptr;
    void onSend(const minx::SockAddr& to, const minx::Bytes& b) override {
      try {
        out->sendExtension(to, b);
      } catch (const std::exception&) {
        // The socket is closed.
      }
    }
  };
  using WorkGuard =
    boost::asio::executor_work_guard<boost::asio::io_context::executor_type>;

  std::shared_ptr<Conn> open(const KeyPair& who, uint16_t port, uint8_t verb,
                             ces::Bytes pre) {
    auto c = std::make_shared<Conn>(taskIO_);
    boost::asio::post(taskIO_, [this, c, who, port, verb, pre = std::move(pre)] {
      conns_.push_back(c);
      c->stream_ = std::make_shared<minx::RudpStream>(taskIO_.get_executor());
      const minx::SockAddr server(
        boost::asio::ip::make_address_v6(boost::asio::ip::v4_mapped,
                                         boost::asio::ip::make_address_v4("127.0.0.1")),
        port);
      if (rudp_->registerChannel(server, ++channel_, c->stream_)) c->attach(who, verb, pre);
      else c->answer(CES_ERROR_INTERNAL);
    });
    return c;
  }

  void tick() {
    rudp_->tick(getMonotonicMicros());
    timer_.expires_after(std::chrono::milliseconds(2));
    timer_.async_wait([this](const boost::system::error_code& ec) {
      if (!ec) tick();
    });
  }

  boost::asio::io_context netIO_;
  boost::asio::io_context taskIO_;
  WorkGuard netWork_{netIO_.get_executor()};
  WorkGuard taskWork_{taskIO_.get_executor()};
  boost::asio::steady_timer timer_{taskIO_};
  Listener listener_;
  Sender sender_;
  std::unique_ptr<minx::Minx> minx_;
  std::unique_ptr<minx::Rudp> rudp_;
  std::vector<std::weak_ptr<Conn>> conns_;   // on the task thread
  uint32_t channel_ = 0;
  std::thread netThread_;
  std::thread taskThread_;
};

}  // namespace ces

namespace ces::loadtest {

inline std::string readBytes(const fs::path& p) {
  std::ifstream f(p.string(), std::ios::binary);
  std::ostringstream ss;
  ss << f.rdbuf();
  return ss.str();
}

inline void writeBytes(const fs::path& p, const std::string& bytes) {
  fs::create_directories(p.parent_path());
  std::ofstream f(p.string(), std::ios::binary | std::ios::trunc);
  f.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}

struct LoadableFixture {
  std::unique_ptr<CesServer> server;
  fs::path tempDir;
  uint16_t rpcPort = 0;
  minx::Hash serverPriv;
  KeyPair serverKey;   // signs as the server, for files in /s/
  KeyPair ownerKey;    // owns the programs
  LuaDialer dialer;

  LoadableFixture()
      : serverPriv([] { minx::Hash h; h.fill(0xD7); return h; }()),
        serverKey(serverPriv) {
    blog::init();
    blog::set_level(blog::fatal);
    blog::set_level("plex", blog::fatal);
    tempDir = makeUniqueTempDir("loadable");

    CesConfig cfg = makeTestConfig(tempDir, serverPriv, std::numeric_limits<uint64_t>::max());
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = {
      {"/ces/file/1",    "builtin:file"},
      {"/ces/compute/1", "builtin:compute"},
      {"/ces/lua/1",     "builtin:lua"},
    };
    cfg.cesFileStoreMaxBytes = 16ull * 1024 * 1024;
    cfg.feeFileRent = 1;
    cfg.computeMaxInstances = 8;
    cfg.feeComputeSlotSec = 1;
    cfg.cesComputeChildBinary = ces::e2e::findBinary("cesluajitd");
    cfg.cesComputeUser = "";
    cfg.cesComputeWorkDir = (tempDir / "cescompute").string();

    server = std::make_unique<CesServer>(cfg);
    BOOST_REQUIRE(server->start(0) > 0);
    rpcPort = server->_rpcBoundPort();
    BOOST_REQUIRE(rpcPort > 0);
    server->_brr(ownerKey.getPublicKeyAsHash(), 10'000'000'000);
    server->_brr(serverKey.getPublicKeyAsHash(), 10'000'000'000);
  }

  ~LoadableFixture() {
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(tempDir, ec);
  }

  fs::path storeDir() const { return fs::path(server->_config().cesFileStoreDir); }

  fs::path treeFile(const std::string& rel) const {
    return storeDir() / "s" / "loadables" / rel;
  }

  void deploy(const std::string& rel, const std::string& text) {
    writeBytes(treeFile(rel), text);
  }

  void deployFromRepo(const std::string& rel) {
    const fs::path src = fs::path(CES_SOURCE_DIR) / "loadables" / rel;
    BOOST_REQUIRE_MESSAGE(fs::exists(src), "no " << src.string());
    deploy(rel, readBytes(src));
  }

  std::unique_ptr<CesFileClient> fileClient(const KeyPair& signer) {
    auto fc = std::make_unique<CesFileClient>();
    fc->setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(fc->connect("localhost", rpcPort, signer));
    return fc;
  }

  uint64_t launch(const std::string& name, const std::string& src) {
    const std::string path = "/h/" + ownerKey.getPublicKeyHexStr() + "/" + name;
    auto fc = fileClient(ownerKey);
    uint64_t bal = 0, cost = 0;
    CES_REQUIRE_OK(fc->create(path, src.size(), 0, 100'000'000ULL, bal, cost));
    CES_REQUIRE_OK(fc->write(path, 0, ces::Bytes(src.begin(), src.end()), bal));
    fc->disconnect();
    CesComputeClient cc;
    cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
    uint64_t pid = 0, startedAt = 0;
    CES_REQUIRE_OK(cc.launch(path, pid, startedAt));
    cc.disconnect();
    BOOST_REQUIRE(pid > 0);
    return pid;
  }

  void kill(uint64_t pid) {
    CesComputeClient cc;
    cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
    CES_REQUIRE_OK(cc.kill(pid));
    cc.disconnect();
  }

  // The answer of on_l2call of `pid`.
  std::string call(uint64_t pid) {
    CesComputeClient cc;
    cc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(cc.connect("localhost", rpcPort, ownerKey));
    ces::Bytes reply;
    CES_REQUIRE_OK(cc.call(pid, 0, {}, reply));
    cc.disconnect();
    return std::string(reply.begin(), reply.end());
  }

  // Dial `pid`, and send `in`. The end of the program ends the dial too, after all
  // that the program wrote.
  std::shared_ptr<LuaDialer::Conn> dial(uint64_t pid, const std::string& in = "") {
    auto c = dialer.dial(ownerKey, rpcPort, pid);
    CES_REQUIRE_OK(c->status());
    if (!in.empty()) c->send(in);
    return c;
  }
};

}  // namespace ces::loadtest
