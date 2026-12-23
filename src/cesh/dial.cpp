// dial.cpp — implementation of `cesh dial <pid>`.
//
// We don't reuse CesComputeClient because (a) it's hardcoded to
// /ces/compute/1, and (b) it has a verb-driven request/response loop while
// dial flips into raw byte-pump mode after ATTACH. The bind itself is the
// shared client of bind_client.h.

#include "dial.h"
#include "platform.h"

#include <ces/cesplex/bind_client.h>
#include <ces/cesplex/wire.h>
#include <ces/buffer.h>
#include <ces/types.h>
#include <ces/util/ctrlc.h>
#include <ces/util/resolver.h>

#include <minx/blog.h>
#include <minx/minx.h>
#include <minx/rudp/rudp.h>
#include <minx/rudp/rudp_stream.h>
#include <minx/stdext.h>
#include <minx/types.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#ifndef _WIN32
#include <boost/asio/posix/stream_descriptor.hpp>
#endif
#include <boost/asio/read.hpp>
#include <boost/asio/read_until.hpp>
#include <boost/asio/signal_set.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/udp.hpp>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <unistd.h>           // STDIN_FILENO, STDOUT_FILENO, ::write
#include <errno.h>
#include <fcntl.h>
#include <termios.h>
#endif

#include <array>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <sstream>
#include <cstdio>
#include <cstring>
#include <functional>
#include <future>
#include <istream>
#include <iostream>
#include <memory>
#include <mutex>
#include <random>
#include <span>
#include <string>
#include <thread>
#include <vector>

LOG_MODULE("cesh");

namespace ces {

namespace {

constexpr const char* kLuaProto = "/ces/lua/1";
constexpr uint8_t kVerbAttach       = 0x01;
constexpr uint8_t kVerbAttachByName = 0x02;

// Per-call timeouts. Long enough to absorb LAN+WAN jitter, short
// enough that a hung server gives the user back the prompt.
constexpr auto kBindTimeout    = std::chrono::seconds(10);
constexpr auto kAttachTimeout  = std::chrono::seconds(10);

// A greeting rides the ATTACH reply, up to this size. The server states the
// size, so cesh caps it before it allocates.
constexpr uint32_t kMaxGreeting = 1 << 20;

uint64_t nowMicros() {
  return static_cast<uint64_t>(
    std::chrono::duration_cast<std::chrono::microseconds>(
      std::chrono::system_clock::now().time_since_epoch()).count());
}

// Wait for `fut`, at most `limit`. SIGINT and SIGTERM end the wait too, so the
// dial closes its channel and ends. Until the pump takes the signals, the
// handler of util/ctrlc only sets a flag.
template <typename T>
bool waitReady(std::future<T>& fut, std::chrono::steady_clock::duration limit) {
  const auto end = std::chrono::steady_clock::now() + limit;
  while (!ces::interrupted() && std::chrono::steady_clock::now() < end) {
    if (fut.wait_for(std::chrono::milliseconds(20)) == std::future_status::ready)
      return true;
  }
  return false;
}

// --extsign control-channel helpers: line-based on fd 0/1, read byte-by-byte so
// we never consume past the newline into the raw byte pipe that follows.
bool hexToBytes(const std::string& hex, uint8_t* out, size_t n) {
  if (hex.size() != n * 2) return false;
  auto hv = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i < n; i++) {
    int hi = hv(hex[2 * i]), lo = hv(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

std::string readControlLine() {
  std::string s;
  char c = 0;
  for (;;) {
    std::ptrdiff_t r = ces::platform::readStdinRaw(&c, 1);
    if (r <= 0) return s;             // EOF/error: caller treats short line as error
    if (c == '\n') break;
    if (c != '\r') s.push_back(c);
  }
  return s;
}

void writeControlLine(const std::string& s) {
  std::string o = s + "\n";
  (void)ces::platform::writeAllStdoutRaw(o.data(), o.size());
}

// All BE serialization goes through ces::Buffer (see ces/buffer.h).

class NoopListener : public minx::MinxListener {};

// Outbound-only Rudp::Listener — forwards onSend to the local Minx,
// no inbound channel acceptance.
class DialRudpListener : public minx::Rudp::Listener {
public:
  void setMinx(minx::Minx* m) { minx_ = m; }
  void onSend(const minx::SockAddr& peer,
              const minx::Bytes& bytes) override {
    if (!minx_) return;
    try { minx_->sendExtension(peer, bytes); }
    catch (const std::exception&) { /* socket closed during teardown */ }
  }
private:
  minx::Minx* minx_ = nullptr;
};

// Resolve host:rpcPort → SockAddr (v6, IPv4-mapped if needed).
bool resolvePeer(const std::string& host, uint16_t port,
                 minx::SockAddr& out, std::string& err) {
  boost::asio::io_context ioc;
  boost::asio::ip::udp::resolver res(ioc);
  boost::system::error_code ec;
  auto results = res.resolve(ces::Resolver::unbracket(host), std::to_string(port), ec);
  if (ec || results.empty()) {
    err = "resolve(" + host + "): " +
          (ec ? ec.message() : std::string("no results"));
    return false;
  }
  auto addr = results.begin()->endpoint().address();
  if (addr.is_v4()) {
    addr = boost::asio::ip::make_address_v6(
      boost::asio::ip::v4_mapped, addr.to_v4());
  }
  out = minx::SockAddr(addr, port);
  return true;
}

// The exit code for the end of the channel. eof is a clean close of the other side.
// After any other end, the output can be a part of the answer.
int exitCodeForEnd(const boost::system::error_code& ec,
                   const minx::RudpStream& stream) {
  if (ec == boost::asio::error::eof) return 0;
  std::cerr << "Error: the program did not close the connection. "
            << (stream.getCloseReason() == minx::Rudp::CloseReason::IDLE
                  ? "Nothing came from the server for a minute.\n"
                  : "The program ended, or the server dropped the connection.\n");
  return 1;
}

// Synchronous dial driver. Owns minx, rudp, two io_contexts, two
// threads. Lifetime bounded by runDial(). Not thread-safe — only the
// runDial() main thread touches public methods; everything inside
// runs on netIO_ or taskIO_.
class Dialer {
public:
  using WorkGuard = boost::asio::executor_work_guard<
    boost::asio::io_context::executor_type>;

  ~Dialer() { stop(); }

  // Spin up the network stack and open the local UDP socket.
  // Returns empty string on success, error message on failure.
  std::string start(const minx::SockAddr& peer) {
    peer_ = peer;

    minx::MinxConfig mc{};
    mc.instanceName = "cesh-dial";
    mc.randomXVMsToKeep = 0;
    mc.randomXInitThreads = 0;
    mc.trustLoopback = true;
    // The Minx defaults are sized for a server (about 45 MB, written up front).
    // A dial has one peer, and the web gateway runs one dial for each open
    // WebSocket.
    mc.recvBuffersSize = 1024;
    mc.spamFilterWidth = 1024;
    minx_ = std::make_unique<minx::Minx>(&listener_, mc);

    minx::RudpConfig rcfg{};
    rcfg.maxChannelsPerPeer = 2;
    rcfg.handshakeMaxRetries = kRudpOpenRetries;
    rcfg.baseTickInterval = std::chrono::milliseconds(1);
    rcfg.clock = getMonotonicMicros;
    rudpListener_.setMinx(minx_.get());
    rudp_ = std::make_unique<minx::Rudp>(&rudpListener_, rcfg);

    {
      minx::MinxStdExtensions stdExt;
      stdExt.registerExtension(
        minx::Rudp::KEY_V0,
        [this](const minx::SockAddr& p, uint64_t key,
               const minx::Bytes& payload) {
          if (rudp_) rudp_->onPacket(p, key, payload, getMonotonicMicros());
        });
      minx_->setExtensionHandler(std::move(stdExt).build());
    }

    boundPort_ = minx_->openSocket(
      boost::asio::ip::address_v6::any(), 0, netIO_, taskIO_);
    if (boundPort_ == 0) return "failed to open local UDP socket";

    netGuard_ = std::make_unique<WorkGuard>(netIO_.get_executor());
    taskGuard_ = std::make_unique<WorkGuard>(taskIO_.get_executor());
    netThread_ = std::thread([this]() { netIO_.run(); });
    taskThread_ = std::thread([this]() { taskIO_.run(); });

    tickTimer_ = std::make_shared<boost::asio::steady_timer>(taskIO_);
    boost::asio::post(taskIO_, [this]() { scheduleTick(); });

    std::mt19937 rng(std::random_device{}());
    channel_ = 0;
    while (channel_ == 0) channel_ = rng();

    return "";
  }

  void stop() {
    if (!minx_) return;
    // End the channel first, so the server frees its slot and stops metering
    // it now, also after a timeout. A no-op if the channel already ended.
    if (rudp_ && channel_ != 0 && !taskIO_.stopped()) {
      auto done = std::make_shared<std::promise<void>>();
      auto fut = done->get_future();
      boost::asio::post(taskIO_,
        [rudp = rudp_.get(), peer = peer_, ch = channel_, done] {
          rudp->closeChannel(peer, ch);
          done->set_value();
        });
      fut.wait_for(std::chrono::seconds(1));
    }
    flushSends();
    minx_->closeSocket(/*shouldPoll=*/!taskThread_.joinable());
    if (netGuard_) netGuard_->reset();
    if (taskGuard_) taskGuard_->reset();
    netIO_.stop();
    taskIO_.stop();
    if (netThread_.joinable()) netThread_.join();
    if (taskThread_.joinable()) taskThread_.join();
    stream_.reset();
    tickTimer_.reset();   // not before the join: its thread arms it
    rudp_.reset();
    minx_.reset();
    rudpListener_.setMinx(nullptr);
    netGuard_.reset();
    taskGuard_.reset();
    boundPort_ = 0;
  }

  // Open the channel, send the protocol name and read the server hello.
  // `expected` (if non-null) must be the key in the hello; otherwise we take
  // the key that the hello gives (TOFU). Nothing is signed yet. Returns empty string on success,
  // error message otherwise.
  std::string connect(const minx::Hash* expected, ServerHello& hello) {
    std::optional<minx::Hash> want;
    if (expected) want = *expected;
    auto run = std::make_shared<std::promise<std::string>>();
    auto fut = run->get_future();
    auto helloOut = std::make_shared<ServerHello>();
    boost::asio::post(taskIO_, [this, want, helloOut, run]() {
      rudp_->tick(getMonotonicMicros());
      stream_ = std::make_shared<minx::RudpStream>(taskIO_.get_executor());
      if (!rudp_->registerChannel(peer_, channel_, stream_)) {
        run->set_value("rudp registerChannel failed");
        return;
      }
      asyncStartBind(stream_, kLuaProto, want,
        [helloOut, run](BindError err, ServerHello h) {
          *helloOut = h;
          run->set_value(err == BindError::None ? std::string()
                                                : bindErrorText(err));
        });
    });
    if (!waitReady(fut, kBindTimeout))
      return "no hello from the server";
    std::string err = fut.get();
    if (err.empty()) hello = *helloOut;
    return err;
  }

  // The bind on /ces/lua/1, signed here with `signer`, for the hello that
  // connect() read. On success, bindDigest_ is the digest of this bind.
  std::string bind(const KeyPair& signer, const ServerHello& hello) {
    return sendBind(buildBindRequest(kLuaProto, nowMicros(), signer, hello),
                    hello);
  }

  // External-signing bind: the same request, signed elsewhere (no private
  // key here). `pubkey` is the 32-byte client key; `sig` is over
  // computeBindRequestDigest(kLuaProto, timeUs, pubkey, hello).
  std::string bindExt(std::span<const uint8_t> pubkey, uint64_t timeUs,
                      const Signature& sig, const ServerHello& hello) {
    return sendBind(
      buildBindRequestSigned(kLuaProto, timeUs, pubkey, hello, sig), hello);
  }

  // ATTACH (0x01, numeric pid) or ATTACH_BY_NAME (0x02, service target),
  // signed here over the digest of the last bind that succeeded (bindDigest_).
  std::string attach(const KeyPair& signer,
                     uint64_t pid,
                     const std::string& target,
                     uint8_t& outStatus,
                     uint64_t& outConnId,
                     std::string& outGreeting) {
    uint8_t verb = target.empty() ? kVerbAttach : kVerbAttachByName;
    ces::Bytes preamble;
    if (target.empty()) {
      ces::Buffer::put<uint64_t>(preamble, pid);
    } else {
      ces::Buffer::put<uint16_t>(preamble, static_cast<uint16_t>(target.size()));
      preamble.insert(preamble.end(), target.begin(), target.end());
    }
    Signature sig = ces::signPerOp(
      signer, verb,
      std::span<const uint8_t>(preamble.data(), preamble.size()),
      bindDigest_);
    return attachSigned(sig, pid, target, outStatus, outConnId, outGreeting);
  }

  // The ATTACH / ATTACH_BY_NAME verb with a signature made here or elsewhere
  // (--extsign). Fills outStatus, outConnId and the greeting of the program.
  std::string attachSigned(const Signature& sig,
                           uint64_t pid,
                           const std::string& target,
                           uint8_t& outStatus,
                           uint64_t& outConnId,
                           std::string& outGreeting) {
    uint8_t verb = target.empty() ? kVerbAttach : kVerbAttachByName;
    ces::Bytes preamble;
    if (target.empty()) {
      ces::Buffer::put<uint64_t>(preamble, pid);
    } else {
      ces::Buffer::put<uint16_t>(preamble, static_cast<uint16_t>(target.size()));
      preamble.insert(preamble.end(), target.begin(), target.end());
    }

    // Wire shape: [u8 verb][u32 BE preamble_len][preamble][65 sig].
    const size_t totalSize = ces::CES_PLEX_VERB_SIZE
                             + ces::CES_PLEX_PREAMBLE_LEN_SIZE
                             + preamble.size() + sig.size();
    minx::Bytes wire(totalSize);
    minx::Buffer buf(wire);
    buf.put<uint8_t>(verb);
    buf.put<uint32_t>(static_cast<uint32_t>(preamble.size()));
    buf.put(std::span<const uint8_t>(preamble.data(), preamble.size()));
    buf.put(sig);

    auto run = std::make_shared<std::promise<std::string>>();
    auto fut = run->get_future();
    auto wireBuf = std::make_shared<minx::Bytes>(std::move(wire));
    auto strm = stream_;
    // Outputs are written by handlers on taskIO_ and copied to the
    // caller's refs only once the future is ready — never through the
    // stack refs, so a late handler can't poke a freed frame on timeout.
    auto statusOut = std::make_shared<uint8_t>(0xFF);
    auto connIdOut = std::make_shared<uint64_t>(0);
    auto greetingOut = std::make_shared<std::string>();
    // "", or the error when the server did not sign this answer to this ATTACH.
    auto check = [server = PublicKey(serverPk_), verb,
                  hash = ces::sigDedupHash(sig)](
                   uint8_t status, std::span<const uint8_t> pre,
                   std::span<const uint8_t> trailer) {
      return ces::verifyPerOpResponse(server, verb, status, pre, hash, trailer)
               ? std::string()
               : std::string("the server did not sign this answer");
    };

    boost::asio::post(taskIO_,
      [strm, wireBuf, statusOut, connIdOut, greetingOut, run, check]() {
        boost::asio::async_write(
          *strm, boost::asio::buffer(*wireBuf),
          [strm, wireBuf, statusOut, connIdOut, greetingOut, run, check]
          (const boost::system::error_code& ec, std::size_t) {
            if (ec) {
              run->set_value("attach write: " + ec.message()); return;
            }
            auto stBuf = std::make_shared<std::array<uint8_t, 1>>();
            boost::asio::async_read(
              *strm, boost::asio::buffer(*stBuf),
              [strm, stBuf, statusOut, connIdOut, greetingOut, run, check]
              (const boost::system::error_code& ec2, std::size_t) {
                if (ec2) {
                  run->set_value("attach read status: " + ec2.message());
                  return;
                }
                uint8_t status = (*stBuf)[0];
                *statusOut = status;
                if (status != CES_OK) {
                  auto tr = std::make_shared<ces::Bytes>(
                    ces::CES_PLEX_RESP_TRAILER_SIZE);
                  boost::asio::async_read(
                    *strm, boost::asio::buffer(*tr),
                    [tr, run, status, check](
                      const boost::system::error_code& ec3, std::size_t) {
                      run->set_value(ec3 ? "attach read tail: " + ec3.message()
                                         : check(status, {}, *tr));
                    });
                  return;
                }
                // OK preamble: [connId u64][greetingLen u32], then
                // [greeting][trailer].
                auto head = std::make_shared<std::array<uint8_t, 12>>();
                boost::asio::async_read(
                  *strm, boost::asio::buffer(*head),
                  [strm, head, connIdOut, greetingOut, run, check]
                  (const boost::system::error_code& ec3, std::size_t) {
                    if (ec3) {
                      run->set_value("attach read head: " + ec3.message());
                      return;
                    }
                    *connIdOut = ces::Buffer::peek<uint64_t>(head->data());
                    uint32_t greetingLen = ces::Buffer::peek<uint32_t>(
                      std::span<const uint8_t>(head->data(), head->size()), 8);
                    if (greetingLen > kMaxGreeting) {
                      run->set_value("the greeting of the program is too big");
                      return;
                    }
                    auto rest = std::make_shared<ces::Bytes>(
                      static_cast<size_t>(greetingLen) +
                      ces::CES_PLEX_RESP_TRAILER_SIZE);
                    boost::asio::async_read(
                      *strm, boost::asio::buffer(*rest),
                      [head, rest, greetingLen, greetingOut, run, check](
                        const boost::system::error_code& ec4, std::size_t) {
                        if (ec4) {
                          run->set_value("attach read rest: " + ec4.message());
                          return;
                        }
                        ces::Bytes pre(head->begin(), head->end());
                        pre.insert(pre.end(), rest->begin(), rest->begin() + greetingLen);
                        greetingOut->assign(rest->begin(), rest->begin() + greetingLen);
                        run->set_value(check(
                          CES_OK, pre,
                          std::span<const uint8_t>(*rest).subspan(greetingLen)));
                      });
                  });
              });
          });
      });
    if (!waitReady(fut, kAttachTimeout))
      return "attach timeout";
    std::string err = fut.get();
    if (err.empty()) {
      outStatus = *statusOut;
      outConnId = *connIdOut;
      outGreeting = *greetingOut;
    }
    return err;
  }

  // Drive the data pump until the channel ends or a signal
  // arrives. Returns the exit code (0 / 1 / 129 / 130 / 143). All operations
  // run on taskIO_; the calling thread blocks on a promise.
  int runDataPump(std::chrono::milliseconds keepAlive) {
    auto exitCode = std::make_shared<std::promise<int>>();
    auto exitFut = exitCode->get_future();
    auto exitSet = std::make_shared<std::atomic<bool>>(false);

    auto signals = std::make_shared<boost::asio::signal_set>(
      taskIO_, SIGINT, SIGTERM);
#ifdef SIGHUP
    // The terminal window closed. Under nohup the signal is ignored, and it
    // stays ignored.
    if (std::signal(SIGHUP, SIG_IGN) != SIG_IGN) signals->add(SIGHUP);
#endif
    // A signal that came before this line only set the flag. The destructor
    // closes the channel.
    if (ces::interrupted()) return 143;

    auto setExit = [exitCode, exitSet](int code) {
      bool expected = false;
      if (exitSet->compare_exchange_strong(expected, true))
        exitCode->set_value(code);
    };

    auto strm = stream_;

#ifdef _WIN32
    auto stopStdin = std::make_shared<std::atomic<bool>>(false);
    auto stdinDone = std::make_shared<std::atomic<bool>>(false);
    HANDLE rawEv = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
    auto stopEv = std::shared_ptr<void>(rawEv, [](void* h) {
      if (h) ::CloseHandle(static_cast<HANDLE>(h));
    });

    auto signalStopStdin = [stopStdin, stopEv]() {
      stopStdin->store(true);
      if (stopEv) ::SetEvent(static_cast<HANDLE>(stopEv.get()));
    };

    // ---- channel -> stdout pump ----
    auto chanBuf = std::make_shared<std::array<uint8_t, 4096>>();
    auto readChan = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> readChanW = readChan;
    *readChan = [strm, chanBuf, readChanW, signals, setExit, signalStopStdin]() {
      strm->async_read_some(
        boost::asio::buffer(*chanBuf),
        [strm, chanBuf, readChanW, signals, setExit, signalStopStdin]
        (const boost::system::error_code& ec, std::size_t n) {
          if (ec) {
            boost::system::error_code cec;
            signals->cancel(cec);
            signalStopStdin();
            setExit(exitCodeForEnd(ec, *strm));
            return;
          }
          if (n > 0) {
            if (!ces::platform::writeAllStdoutRaw(chanBuf->data(), n)) {
              boost::system::error_code cec;
              strm->close();
              signals->cancel(cec);
              signalStopStdin();
              setExit(1);
              return;
            }
          }
          if (auto self = readChanW.lock()) (*self)();
        });
    };

    // ---- signal handler ----
    signals->async_wait(
      [setExit, strm, signalStopStdin]
      (const boost::system::error_code& ec, int signo) {
        if (ec) return;
        strm->close();
        signalStopStdin();
        int code = (signo == SIGTERM) ? 143 : 130;
        setExit(code);
      });

    // ---- stdin -> channel pump (dedicated reader thread; Windows stdin is
    // not an overlapped IOCP handle) ----
    struct IoGate {
      std::mutex mu;
      boost::asio::io_context* io = nullptr;
      bool alive = true;
    };
    auto ioGate = std::make_shared<IoGate>();
    ioGate->io = &taskIO_;
    auto threadMu = std::make_shared<std::mutex>();
    auto threadHandle = std::make_shared<std::shared_ptr<void>>();
    std::thread stdinThread([strm, ioGate, stopStdin, stdinDone, stopEv, threadMu, threadHandle]() {
      {
        HANDLE dup = nullptr;
        if (::DuplicateHandle(::GetCurrentProcess(), ::GetCurrentThread(),
                              ::GetCurrentProcess(), &dup,
                              0, FALSE, DUPLICATE_SAME_ACCESS)) {
          std::lock_guard<std::mutex> lk(*threadMu);
          *threadHandle = std::shared_ptr<void>(dup, [](void* h) {
            if (h) ::CloseHandle(static_cast<HANDLE>(h));
          });
        }
      }

      auto sendChunk = [&](std::shared_ptr<ces::Bytes> out) -> bool {
        if (out->empty() || stopStdin->load()) return !stopStdin->load();
        auto wrote = std::make_shared<std::promise<bool>>();
        auto fut = wrote->get_future();
        {
          std::lock_guard<std::mutex> lk(ioGate->mu);
          if (!ioGate->alive || !ioGate->io || stopStdin->load()) return false;
          boost::asio::post(*ioGate->io, [strm, out, wrote]() {
            boost::asio::async_write(
              *strm, boost::asio::buffer(*out),
              [out, wrote](const boost::system::error_code& wec, std::size_t) {
                wrote->set_value(!wec);
              });
          });
        }
        try {
          return fut.get();
        } catch (const std::future_error&) {
          return false;
        }
      };

      HANDLE hIn = ::GetStdHandle(STD_INPUT_HANDLE);
      DWORD cmode = 0;
      const bool isConsole = (hIn != INVALID_HANDLE_VALUE && hIn != nullptr &&
                              ::GetConsoleMode(hIn, &cmode) != 0);
      const bool rawConsole = isConsole && (cmode & ENABLE_LINE_INPUT) == 0;
      if (rawConsole) {
        std::string chunk;
        std::uint16_t hiSurr = 0;
        while (!stopStdin->load()) {
          chunk.clear();
          int r = ces::platform::readConsoleUtf8(
            hIn, chunk, hiSurr, -1, nullptr, stopEv.get());
          if (r == -2) continue;
          if (r != 1) break;
          auto out = std::make_shared<ces::Bytes>(
            reinterpret_cast<const uint8_t*>(chunk.data()),
            reinterpret_cast<const uint8_t*>(chunk.data()) + chunk.size());
          if (!sendChunk(std::move(out))) break;
        }
      } else {
        std::array<uint8_t, 4096> buf{};
        while (!stopStdin->load()) {
          DWORD got = 0;
          BOOL ok = (hIn != INVALID_HANDLE_VALUE && hIn != nullptr)
            ? ::ReadFile(hIn, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr)
            : FALSE;
          if (!ok || got == 0) break;
          if (stopStdin->load()) break;
          auto out = std::make_shared<ces::Bytes>();
          out->reserve(got);
          if (isConsole) {
            // Cooked Windows console emits "\r\n" on Enter; normalize to "\n"
            // for remote line-oriented programs (pipes keep exact raw bytes).
            for (DWORD i = 0; i < got; ++i) {
              if (buf[i] == '\r' && i + 1 < got && buf[i + 1] == '\n') continue;
              out->push_back(buf[i]);
            }
          } else {
            out->assign(buf.begin(), buf.begin() + got);
          }
          if (!out->empty() && !sendChunk(std::move(out))) break;
        }
      }
      {
        std::lock_guard<std::mutex> lk(ioGate->mu);
        if (ioGate->alive && ioGate->io)
          boost::asio::post(*ioGate->io, [strm] {
            strm->setKeepAlive(std::chrono::microseconds(0));
          });
      }
      stdinDone->store(true);
    });

    boost::asio::post(taskIO_, [readChan, strm, keepAlive]() {
      strm->setKeepAlive(keepAlive);
      (*readChan)();
    });

    int code = exitFut.get();

    boost::system::error_code cec;
    signals->cancel(cec);
    {
      std::lock_guard<std::mutex> lk(ioGate->mu);
      ioGate->alive = false;
      ioGate->io = nullptr;
    }
    // Close stream before draining stdinThread so any in-flight sendChunk
    // async_write completes immediately instead of blocking fut.get().
    strm->close();
    signalStopStdin();
    if (stdinThread.joinable()) {
      for (int i = 0; i < 50 && !stdinDone->load(); ++i) {
        std::shared_ptr<void> th;
        {
          std::lock_guard<std::mutex> lk(*threadMu);
          th = *threadHandle;
        }
        if (th) ::CancelSynchronousIo(static_cast<HANDLE>(th.get()));
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
      }
      if (stdinDone->load()) {
        stdinThread.join();
      } else {
        // Fallback if a host pipe handle ignores CancelSynchronousIo: all
        // captured state is shared_ptr-owned and ioGate->alive is false.
        stdinThread.detach();
      }
    }
    return code;
#else
    // The async reads make the open file of stdin non-blocking. A terminal
    // shares that file with the shell, so it gets its flags back at the end.
    const int stdinFlags = ::fcntl(STDIN_FILENO, F_GETFL);
    auto stdinFd = std::make_shared<
      boost::asio::posix::stream_descriptor>(taskIO_, STDIN_FILENO);

    // The two recursive pump callbacks are owned here by shared_ptr and
    // re-armed through weak_ptrs. taskIO_ keeps running until the Dialer
    // is destroyed (well after this frame returns on exit), so a late
    // continuation must not re-enter a callback whose frame is gone:
    // lock() yields null once this frame drops the last strong ref.

    // ---- channel → stdout pump ----
    auto chanBuf = std::make_shared<std::array<uint8_t, 4096>>();
    auto readChan = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> readChanW = readChan;
    *readChan = [strm, chanBuf, readChanW, stdinFd, signals, setExit]() {
      strm->async_read_some(
        boost::asio::buffer(*chanBuf),
        [strm, chanBuf, readChanW, stdinFd, signals, setExit]
        (const boost::system::error_code& ec, std::size_t n) {
          if (ec) {
            // Channel closed by any party. Cancel stdin reader and
            // signal handler so taskIO_ can drain.
            boost::system::error_code cec;
            stdinFd->cancel(cec);
            signals->cancel(cec);
            setExit(exitCodeForEnd(ec, *strm));
            return;
          }
          if (n > 0) {
            // Blocking write to stdout — io thread is the only writer.
            // EINTR-resume; any other write error means stdout is gone,
            // which we treat as terminal.
            if (!ces::platform::writeAllStdoutRaw(chanBuf->data(), n)) {
              // Tear down: stdout died, no point in keeping the
              // channel up.
              boost::system::error_code cec;
              strm->close();
              stdinFd->cancel(cec);
              signals->cancel(cec);
              setExit(1);
              return;
            }
          }
          if (auto self = readChanW.lock()) (*self)();
        });
    };

    // ---- stdin → channel pump ----
    auto stdinBuf = std::make_shared<std::array<uint8_t, 4096>>();
    auto readStdin = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> readStdinW = readStdin;
    *readStdin = [strm, stdinFd, stdinBuf, readStdinW, exitSet]() {
      // A signal can end the pump before its first read, or before the next one. Then
      // stdin has the flags of the shell again, and a read waits until input comes.
      if (*exitSet) return;
      stdinFd->async_read_some(
        boost::asio::buffer(*stdinBuf),
        [strm, stdinBuf, readStdinW]
        (const boost::system::error_code& ec, std::size_t n) {
          if (ec) {
            // EOF (boost::asio::error::eof) or cancel. Half-close: stop
            // reading stdin, leave the channel up so the program can
            // drain replies. Don't close the stream here. With no more
            // keepalive, a quiet channel ends at its idle time.
            strm->setKeepAlive(std::chrono::microseconds(0));
            return;
          }
          if (n == 0) {
            if (auto self = readStdinW.lock()) (*self)();
            return;
          }
          auto out = std::make_shared<ces::Bytes>(
            stdinBuf->begin(), stdinBuf->begin() + n);
          boost::asio::async_write(
            *strm, boost::asio::buffer(*out),
            [readStdinW, out]
            (const boost::system::error_code& wec, std::size_t) {
              if (wec) {
                // Channel write failed — channel reader will pick up
                // the close on its next async_read_some.
                return;
              }
              if (auto self = readStdinW.lock()) (*self)();
            });
        });
    };

    // ---- signal handler ----
    signals->async_wait(
      [setExit, strm, stdinFd]
      (const boost::system::error_code& ec, int signo) {
        if (ec) return;
        // Active close → channel reader will see eof and tear down.
        // exitCode reflects the signal.
        boost::system::error_code cec;
        strm->close();
        stdinFd->cancel(cec);
        setExit(128 + signo);   // 129 SIGHUP, 130 SIGINT, 143 SIGTERM
      });

    boost::asio::post(taskIO_, [readStdin, readChan, strm, keepAlive]() {
      strm->setKeepAlive(keepAlive);
      (*readStdin)();
      (*readChan)();
    });

    // Whatever ends the pump cancels the read of stdin first, on taskIO_.
    const int code = exitFut.get();
    if (stdinFlags >= 0) ::fcntl(STDIN_FILENO, F_SETFL, stdinFlags);
    return code;
#endif
  }

  // While the channel is quiet, send a probe this often, so that neither side drops it.
  void setKeepAlive(std::chrono::milliseconds every) {
    boost::asio::post(taskIO_, [strm = stream_, every] { strm->setKeepAlive(every); });
  }

  // Synchronous line I/O over the ATTACHed stream: post to taskIO_, wait on a future.
  // Mirrors the bind()/attach() future pattern above. Used by DialLineSession.
  std::string writeAll(std::span<const uint8_t> data) {
    if (!stream_) return "no stream";
    auto run = std::make_shared<std::promise<std::string>>();
    auto fut = run->get_future();
    auto strm = stream_;
    auto buf = std::make_shared<std::vector<uint8_t>>(data.begin(), data.end());
    boost::asio::post(taskIO_, [strm, buf, run]() {
      boost::asio::async_write(
        *strm, boost::asio::buffer(*buf),
        [buf, run](const boost::system::error_code& ec, std::size_t) {
          run->set_value(ec ? ("write: " + ec.message()) : std::string());
        });
    });
    if (!waitReady(fut, std::chrono::seconds(15)))
      return ces::interrupted() ? "stopped by a signal" : "write timeout";
    return fut.get();
  }

  // Read one '\n'-terminated line (newline dropped) into out. lineBuf_ carries any
  // bytes read past the newline to the next call. Touched only on taskIO_.
  std::string readLine(std::string& out, std::chrono::milliseconds timeout) {
    if (!stream_) return "no stream";
    auto run = std::make_shared<std::promise<std::pair<std::string, std::string>>>();
    auto fut = run->get_future();
    auto strm = stream_;
    boost::asio::post(taskIO_, [this, strm, run]() {
      boost::asio::async_read_until(
        *strm, lineBuf_, '\n',
        [this, run](const boost::system::error_code& ec, std::size_t) {
          if (ec) { run->set_value({"read: " + ec.message(), std::string()}); return; }
          std::istream is(&lineBuf_);
          std::string line;
          std::getline(is, line);
          if (!line.empty() && line.back() == '\r') line.pop_back();
          run->set_value({std::string(), line});
        });
    });
    if (!waitReady(fut, timeout))
      return ces::interrupted() ? "stopped by a signal" : "read timeout";
    auto pr = fut.get();
    if (!pr.first.empty()) return pr.first;
    out = pr.second;
    return "";
  }

private:
  // Minx::closeSocket drops queued sends, and with them the close of the channel.
  // So wait until the net thread has sent them, as CesPlexClient does.
  void flushSends() {
    if (!netThread_.joinable()) return;
    for (int round = 0; round < 2 && !netIO_.stopped(); ++round) {
      auto done = std::make_shared<std::promise<void>>();
      auto fut = done->get_future();
      boost::asio::post(netIO_, [done] { done->set_value(); });
      if (fut.wait_for(std::chrono::seconds(1)) != std::future_status::ready)
        return;
    }
  }

  // Write a bind request built for `hello`, and read and check the reply.
  std::string sendBind(minx::Bytes request, const ServerHello& hello) {
    auto run =
      std::make_shared<std::promise<std::pair<std::string, BindDigest>>>();
    auto fut = run->get_future();
    auto strm = stream_;
    boost::asio::post(taskIO_,
      [strm, req = std::move(request), hello, run]() mutable {
        asyncFinishBind(strm, std::move(req), hello,
                        [run](BindError err, BindDigest digest) {
          run->set_value({err == BindError::None ? std::string()
                                                 : bindErrorText(err),
                          digest});
        });
      });
    if (!waitReady(fut, kBindTimeout))
      return "bind handshake timeout";
    auto [err, digest] = fut.get();
    if (err.empty()) {
      bindDigest_ = digest;
      serverPk_ = hello.serverPubkey;
    }
    return err;
  }

  void scheduleTick() {
    if (!tickTimer_ || !rudp_) return;
    tickTimer_->expires_after(std::chrono::milliseconds(10));
    tickTimer_->async_wait(
      [this](const boost::system::error_code& ec) {
        if (ec || !rudp_) return;
        rudp_->tick(getMonotonicMicros());
        scheduleTick();
      });
  }

  NoopListener listener_;
  DialRudpListener rudpListener_;
  std::unique_ptr<minx::Minx> minx_;
  std::unique_ptr<minx::Rudp> rudp_;
  boost::asio::io_context netIO_;
  boost::asio::io_context taskIO_;
  std::unique_ptr<WorkGuard> netGuard_;
  std::unique_ptr<WorkGuard> taskGuard_;
  std::thread netThread_;
  std::thread taskThread_;
  std::shared_ptr<boost::asio::steady_timer> tickTimer_;
  uint16_t boundPort_ = 0;

  minx::SockAddr peer_;
  uint32_t channel_ = 0;
  std::shared_ptr<minx::RudpStream> stream_;
  boost::asio::streambuf lineBuf_;
  // The digest of the last bind that succeeded: the per-op sigs of the
  // channel (the ATTACH) sign it.
  BindDigest bindDigest_{};
  minx::Hash serverPk_{};   // the key of that server
};

// Map ATTACH status → cesh exit code per spec.
int exitCodeForAttachStatus(uint8_t s) {
  switch (s) {
    case CES_OK:                                 return 0;
    case CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND:   return 2;
    case CES_ERROR_COMPUTE_SERVICE_OFFLINE:      return 2;
    case CES_ERROR_NOT_LISTENING:                return 3;
    case CES_ERROR_PROTO_REJECTED:               return 5;
    default:                                     return 1;
  }
}

const char* attachErrorName(uint8_t s) {
  switch (s) {
    case CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND: return "instance not found";
    case CES_ERROR_COMPUTE_SERVICE_OFFLINE:    return "service is offline";
    case CES_ERROR_COMPUTE_CODE_MISMATCH:      return "service code hash mismatch";
    case CES_ERROR_COMPUTE_FUND_TOO_LOW:       return "service fund too low";
    case CES_ERROR_COMPUTE_MAX_INSTANCES:      return "compute max instances reached";
    case CES_ERROR_INSUFFICIENT_BALANCE:       return "insufficient balance";
    case CES_ERROR_NOT_LISTENING:              return "instance not listening";
    case CES_ERROR_PROTO_REJECTED:             return "protocol rejected";
    case CES_ERROR_BAD_NAME:                   return "bad name";
    default:                                   return "attach failed";
  }
}

} // namespace

// --raw: while the dial runs, the terminal on stdin sends each key at once,
// with no echo, and Enter as "\r". Ctrl+C still ends the dial. The terminal
// comes back as it was.
class RawTerminal {
public:
  RawTerminal() {
#ifdef _WIN32
    if (!ces::platform::isStdinTty()) return;
    hIn_ = ::GetStdHandle(STD_INPUT_HANDLE);
    if (hIn_ != INVALID_HANDLE_VALUE && ::GetConsoleMode(hIn_, &savedIn_)) {
      DWORD raw = (savedIn_ & ~static_cast<DWORD>(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT)) |
                  ENABLE_VIRTUAL_TERMINAL_INPUT;
      if (::SetConsoleMode(hIn_, raw)) {
        inOn_ = true;
      } else {
        raw = savedIn_ & ~static_cast<DWORD>(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT);
        inOn_ = ::SetConsoleMode(hIn_, raw) != 0;
      }
    }
    hOut_ = ::GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut_ != INVALID_HANDLE_VALUE && ::GetConsoleMode(hOut_, &savedOut_)) {
      outOn_ = ::SetConsoleMode(hOut_, savedOut_ | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0;
    }
#else
    if (!::isatty(STDIN_FILENO)) return;
    fd_ = ::dup(STDIN_FILENO);   // its own copy: the pump closes stdin at its end
    if (fd_ < 0 || ::tcgetattr(fd_, &saved_) != 0) return;
    termios t = saved_;
    t.c_lflag &= ~(ICANON | ECHO);
    t.c_iflag &= ~ICRNL;
    t.c_cc[VMIN] = 1;
    t.c_cc[VTIME] = 0;
    on_ = ::tcsetattr(fd_, TCSANOW, &t) == 0;
#endif
  }
  ~RawTerminal() {
#ifdef _WIN32
    if (inOn_ && hIn_ != INVALID_HANDLE_VALUE) ::SetConsoleMode(hIn_, savedIn_);
    if (outOn_ && hOut_ != INVALID_HANDLE_VALUE) ::SetConsoleMode(hOut_, savedOut_);
#else
    if (on_) ::tcsetattr(fd_, TCSANOW, &saved_);
    if (fd_ >= 0) ::close(fd_);
#endif
  }
  RawTerminal(const RawTerminal&) = delete;
  RawTerminal& operator=(const RawTerminal&) = delete;

private:
#ifdef _WIN32
  HANDLE hIn_ = INVALID_HANDLE_VALUE;
  HANDLE hOut_ = INVALID_HANDLE_VALUE;
  DWORD savedIn_ = 0;
  DWORD savedOut_ = 0;
  bool inOn_ = false;
  bool outOn_ = false;
#else
  int fd_ = -1;
  termios saved_{};
  bool on_ = false;
#endif
};

int runDial(const DialArgs& args) {
  if (args.rpcPort == 0) {
    std::cerr << "Error: --rpc-port is required for `cesh dial`.\n";
    return 1;
  }

  // Unbuffered binary stdio so raw byte streams survive pipes on Windows too.
  ces::platform::setStdioRawBinary();
  std::setvbuf(stdin,  nullptr, _IONBF, 0);
  std::setvbuf(stdout, nullptr, _IONBF, 0);
#ifdef SIGPIPE
  // `cesh dial ... | head`: a write to the closed pipe fails, and the pump
  // closes the channel. The default action would kill cesh before that.
  std::signal(SIGPIPE, SIG_IGN);
#endif

  minx::SockAddr peer;
  std::string err;
  if (!resolvePeer(args.serverHost, args.rpcPort, peer, err)) {
    std::cerr << "Error: " << err << "\n";
    return 1;
  }

  Dialer dialer;
  if (auto e = dialer.start(peer); !e.empty()) {
    std::cerr << "Error: " << e << "\n";
    return 1;
  }

  const minx::Hash* expected =
    args.expectedServerPk.has_value() ? &*args.expectedServerPk : nullptr;

  // --extsign: the signatures come from a tunneler over a stdio control
  // handshake; no private key here. Read the server hello, hand its
  // key and challenge to the far side so it can sign the bind and the
  // ATTACH, then bind, ATTACH and fall into the same raw byte pipe. Control
  // I/O is on fd 0/1 and strictly precedes the pump.
  if (args.extSign) {
    minx::Hash clientPub{};
    if (!hexToBytes(args.clientPubkeyHex, clientPub.data(), clientPub.size())) {
      writeControlLine("ERR bad --pubkey"); return 1;
    }
    ServerHello hello;
    if (auto e = dialer.connect(expected, hello); !e.empty()) {
      writeControlLine("ERR connect: " + e); return 4;
    }
    writeControlLine("HELLO " + minx::hashToString(hello.serverPubkey) + " " +
                     std::to_string(hello.challenge));

    std::string bindLine = readControlLine();      // "BIND <timeUs> <sigHex>"
    uint64_t timeUs = 0; std::string bindSigHex;
    { std::istringstream is(bindLine); std::string tag;
      if (!(is >> tag >> timeUs >> bindSigHex) || tag != "BIND") {
        writeControlLine("ERR expected BIND"); return 1; } }
    Signature bindSig{};
    if (!hexToBytes(bindSigHex, bindSig.data(), bindSig.size())) {
      writeControlLine("ERR bad bind sig"); return 1;
    }
    if (auto e = dialer.bindExt(
          std::span<const uint8_t>(clientPub.data(), clientPub.size()),
          timeUs, bindSig, hello); !e.empty()) {
      writeControlLine("ERR bind: " + e); return 4;
    }

    std::string attLine = readControlLine();       // "ATTACH <sigHex>"
    std::string attSigHex;
    { std::istringstream is(attLine); std::string tag;
      if (!(is >> tag >> attSigHex) || tag != "ATTACH") {
        writeControlLine("ERR expected ATTACH"); return 1; } }
    Signature attSig{};
    if (!hexToBytes(attSigHex, attSig.data(), attSig.size())) {
      writeControlLine("ERR bad attach sig"); return 1;
    }
    uint8_t st = 0xFF; uint64_t cid = 0; std::string greeting;
    if (auto e = dialer.attachSigned(attSig, args.pid, args.target, st, cid, greeting);
        !e.empty()) {
      writeControlLine("ERR attach: " + e); return 5;
    }
    if (st != CES_OK) {
      writeControlLine(std::string("ERR ") + attachErrorName(st));
      return exitCodeForAttachStatus(st);
    }
    writeControlLine("READY");
    // The greeting rode the accept: it is the first bytes of the raw pipe,
    // exactly as if the program had sent it on open.
    if (!greeting.empty()) {
      (void)ces::platform::writeAllStdoutRaw(greeting.data(), greeting.size());
    }
    return dialer.runDataPump(args.keepAlive);
  }

  ServerHello hello;
  if (auto e = dialer.connect(expected, hello); !e.empty()) {
    std::cerr << "Error: connect: " << e << "\n";
    return 4;
  }
  if (!expected && args.verbose) {
    std::cerr << "TOFU server pubkey: "
              << minx::hashToString(hello.serverPubkey) << "\n";
  }
  if (auto e = dialer.bind(args.signerKey, hello); !e.empty()) {
    std::cerr << "Error: bind: " << e << "\n";
    return 4;
  }

  uint8_t attachStatus = 0xFF;
  uint64_t connId = 0;
  std::string greeting;
  if (auto e = dialer.attach(args.signerKey,
                             args.pid, args.target, attachStatus, connId, greeting);
      !e.empty()) {
    std::cerr << "Error: attach: " << e << "\n";
    return 5;
  }
  if (attachStatus != CES_OK) {
    std::cerr << "Error: " << attachErrorName(attachStatus)
              << " (attach status=" << int(attachStatus) << ")\n";
    return exitCodeForAttachStatus(attachStatus);
  }
  if (args.verbose) {
    std::cerr << "ATTACH ok conn_id=" << connId << "\n";
  }
  // The greeting rode the accept: emit it as the first bytes of the stream,
  // exactly as if the program had sent it on open.
  if (!greeting.empty()) {
    (void)ces::platform::writeAllStdoutRaw(greeting.data(), greeting.size());
  }

  std::optional<RawTerminal> raw;
  if (args.raw) raw.emplace();
  return dialer.runDataPump(args.keepAlive);
}

struct DialLineSession::Impl {
  Dialer dialer;
  bool opened = false;
};

DialLineSession::DialLineSession() : impl_(std::make_unique<Impl>()) {}
DialLineSession::~DialLineSession() = default;

std::string DialLineSession::open(const DialArgs& args) {
  const std::string host = args.serverHost.empty() ? "localhost" : args.serverHost;
  minx::SockAddr peer;
  std::string err;
  if (!resolvePeer(host, args.rpcPort, peer, err)) return err;
  std::string e = impl_->dialer.start(peer);
  if (!e.empty()) return e;
  // On a failure, end the channel now: the caller can keep this object.
  struct EndOnFailure {
    Dialer& dialer;
    bool armed = true;
    ~EndOnFailure() { if (armed) dialer.stop(); }
  } endOnFailure{impl_->dialer};

  const minx::Hash* expected = args.expectedServerPk ? &*args.expectedServerPk : nullptr;
  ServerHello hello;
  e = impl_->dialer.connect(expected, hello);
  if (!e.empty()) return "connect: " + e;
  e = impl_->dialer.bind(args.signerKey, hello);
  if (!e.empty()) return "bind: " + e;

  uint8_t status = 0;
  uint64_t connId = 0;
  std::string greeting;  // consumed from the accept; the line protocol ignores it
  e = impl_->dialer.attach(args.signerKey, args.pid, args.target, status, connId, greeting);
  if (!e.empty()) return "attach: " + e;
  if (status != CES_OK) return std::string("attach: ") + attachErrorName(status);

  impl_->dialer.setKeepAlive(args.keepAlive);   // the reply can take longer than the idle time
  endOnFailure.armed = false;
  impl_->opened = true;
  return "";
}

std::string DialLineSession::request(const std::string& line, std::string& reply,
                                     std::chrono::milliseconds timeout) {
  if (!impl_->opened) return "session not open";
  std::string wire = line;
  wire.push_back('\n');
  std::string e = impl_->dialer.writeAll(std::span<const uint8_t>(
      reinterpret_cast<const uint8_t*>(wire.data()), wire.size()));
  if (!e.empty()) return e;
  return impl_->dialer.readLine(reply, timeout);
}

} // namespace ces
