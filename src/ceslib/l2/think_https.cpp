// think_https.cpp - see think_https.h.

#if defined(CES_THINK) || defined(CES_THINK_HTTPS)

#include <ces/l2/think_https.h>

#include <ces/types.h>
#include <ces/util/log.h>

#include <boost/asio/as_tuple.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/ssl.hpp>

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <fstream>
#include <sstream>

LOG_MODULE("think")

namespace ces {

namespace asio = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;
using tcp = asio::ip::tcp;

struct ThinkHttpsBackend::Impl {
  bool tls = true;
  std::string host, port, prefix, target;
  std::unique_ptr<asio::ssl::context> ctx;
};

namespace {

// The state of one call, shared by the coroutine and the run() loop. Both
// run on the caller's thread (one io_context, one thread).
struct Call {
  const std::atomic<bool>* stop = nullptr;
  const std::function<bool(std::string_view)>* onText = nullptr;
  // The stream to cancel on `stop`. It lives in the coroutine frame, so
  // callAsync clears it before that frame goes away.
  beast::tcp_stream* low = nullptr;
  ThinkSseParser parser;
  ThinkOutcome out;
  bool finished = false;
};

// Clears Call::low on every exit from callAsync, before the stream it
// points to is destroyed.
struct ClearLow {
  Call& c;
  ~ClearLow() { c.low = nullptr; }
};

// End the call before the next step when `stop` is set, so a stopped call
// sends no request.
void throwIfStopped(const Call& c) {
  if (c.stop->load())
    throw boost::system::system_error(asio::error::operation_aborted);
}

template <class Stream>
asio::awaitable<void> exchange(Stream& s, const ThinkHttpsBackend::Impl& im,
                               const std::string& auth,
                               const std::string& body, Call& c) {
  http::request<http::string_body> req{http::verb::post, im.target, 11};
  req.set(http::field::host, im.host);
  if (!auth.empty()) req.set(http::field::authorization, auth);
  req.set(http::field::content_type, "application/json");
  req.set(http::field::accept, "text/event-stream");
  req.set(http::field::user_agent, "ces-think");
  req.body() = body;
  req.prepare_payload();
  throwIfStopped(c);
  co_await http::async_write(s, req, asio::use_awaitable);

  beast::flat_buffer buf;
  http::response_parser<http::buffer_body> p;
  p.body_limit(boost::none);
  co_await http::async_read_header(s, buf, p, asio::use_awaitable);
  const unsigned code = p.get().result_int();

  char tmp[16384];
  if (code != 200) {
    // Read a bounded part of the error body for the log.
    std::string err;
    while (!p.is_done() && err.size() < 65536) {
      p.get().body().data = tmp;
      p.get().body().size = sizeof(tmp);
      auto [ec, n] = co_await http::async_read(
          s, buf, p, asio::as_tuple(asio::use_awaitable));
      if (ec == http::error::need_buffer) ec = {};
      if (ec) break;
      err.append(tmp, sizeof(tmp) - p.get().body().size);
    }
    c.out.status = code == 429 ? CES_ERROR_QUEUE_FULL : CES_ERROR_INTERNAL;
    c.out.billing = ThinkOutcome::kNone;
    c.out.detail = "http " + std::to_string(code) + ": " +
                   thinkErrorMessage(err);
    co_return;
  }

  // The 200 is no work yet, because an API with a queue sends it at once. From the
  // first chunk on, the backend did work that it can bill. When the client leaves,
  // the loop still reads to the usage report. Only `stop` or the timeout ends it early.
  bool bad = false;
  while (!p.is_done()) {
    p.get().body().data = tmp;
    p.get().body().size = sizeof(tmp);
    // async_read waits until tmp is full, and each event must go on at once.
    auto [ec, n] = co_await http::async_read_some(
        s, buf, p, asio::as_tuple(asio::use_awaitable));
    if (ec == http::error::need_buffer) ec = {};
    // A failed read can have bytes too.
    size_t got = sizeof(tmp) - p.get().body().size;
    const bool good = c.parser.feed(std::string_view(tmp, got), *c.onText);
    if (c.parser.started()) c.out.billing = ThinkOutcome::kEstimate;
    if (!good) {
      bad = true;
      break;
    }
    if (c.parser.done() || c.stop->load()) break;
    if (ec) throw boost::system::system_error(ec);
  }
  c.out.outBytes = c.parser.textBytes() + c.parser.reasoningBytes() +
                   c.parser.toolBytes();
  c.out.chat = c.parser.chatEnd();
  if (c.parser.hasUsage()) {
    c.out.usage = c.parser.usage();
    c.out.billing = ThinkOutcome::kUsage;
  }
  if (bad) {
    c.out.status = CES_ERROR_INTERNAL;
    c.out.detail = "malformed stream";
  } else if (!c.parser.error().empty()) {
    c.out.status = CES_ERROR_INTERNAL;
    c.out.detail = c.parser.error();
  } else if (c.parser.stopped() || c.stop->load()) {
    c.out.status = CES_ERROR_INTERNAL;
    c.out.detail = "stopped";
  } else if (!c.parser.done()) {
    // A complete reply ends with "[DONE]". A body that ends before it may
    // have lost text.
    c.out.status = CES_ERROR_INTERNAL;
    c.out.detail = "stream ended early";
  } else {
    c.out.status = CES_OK;
  }
}

asio::awaitable<void> callAsync(const ThinkHttpsBackend::Impl& im,
                                asio::ssl::context* ctx,
                                std::chrono::steady_clock::time_point deadline,
                                std::string auth, std::string body, Call& c) {
  ClearLow clearLow{c};
  throwIfStopped(c);
  auto ex = co_await asio::this_coro::executor;
  tcp::resolver res(ex);
  beast::tcp_stream tcpStream(ex);
  c.low = &tcpStream;
  tcpStream.expires_at(deadline);
  auto eps = co_await res.async_resolve(im.host, im.port, asio::use_awaitable);
  throwIfStopped(c);
  co_await tcpStream.async_connect(eps, asio::use_awaitable);
  if (!im.tls) {
    co_await exchange(tcpStream, im, auth, body, c);
    co_return;
  }
  beast::ssl_stream<beast::tcp_stream> s(std::move(tcpStream), *ctx);
  c.low = &beast::get_lowest_layer(s);
  if (!SSL_set_tlsext_host_name(s.native_handle(), im.host.c_str()))
    throw boost::system::system_error(
        boost::system::error_code(static_cast<int>(::ERR_get_error()),
                                  asio::error::get_ssl_category()));
  s.set_verify_callback(asio::ssl::host_name_verification(im.host));
  throwIfStopped(c);
  co_await s.async_handshake(asio::ssl::stream_base::client,
                             asio::use_awaitable);
  co_await exchange(s, im, auth, body, c);
}

// One GET, the whole body into `out` (at most 1 MB). Throws on a network
// failure; `code` is the HTTP status.
template <class Stream>
asio::awaitable<void> getOn(Stream& s, const ThinkHttpsBackend::Impl& im,
                            const std::string& target, const std::string& auth,
                            unsigned& code, std::string& out) {
  http::request<http::empty_body> req{http::verb::get, target, 11};
  req.set(http::field::host, im.host);
  if (!auth.empty()) req.set(http::field::authorization, auth);
  req.set(http::field::accept, "application/json");
  req.set(http::field::user_agent, "ces-think");
  co_await http::async_write(s, req, asio::use_awaitable);
  beast::flat_buffer buf;
  http::response_parser<http::string_body> p;
  p.body_limit(1024 * 1024);
  co_await http::async_read(s, buf, p, asio::use_awaitable);
  code = p.get().result_int();
  out = std::move(p.get().body());
}

asio::awaitable<void> getAsync(const ThinkHttpsBackend::Impl& im,
                               asio::ssl::context* ctx,
                               std::chrono::steady_clock::time_point deadline,
                               std::string target, std::string auth,
                               unsigned& code, std::string& out) {
  auto ex = co_await asio::this_coro::executor;
  tcp::resolver res(ex);
  beast::tcp_stream tcpStream(ex);
  tcpStream.expires_at(deadline);
  auto eps = co_await res.async_resolve(im.host, im.port, asio::use_awaitable);
  co_await tcpStream.async_connect(eps, asio::use_awaitable);
  if (!im.tls) {
    co_await getOn(tcpStream, im, target, auth, code, out);
    co_return;
  }
  beast::ssl_stream<beast::tcp_stream> s(std::move(tcpStream), *ctx);
  if (!SSL_set_tlsext_host_name(s.native_handle(), im.host.c_str()))
    throw boost::system::system_error(
        boost::system::error_code(static_cast<int>(::ERR_get_error()),
                                  asio::error::get_ssl_category()));
  s.set_verify_callback(asio::ssl::host_name_verification(im.host));
  co_await s.async_handshake(asio::ssl::stream_base::client,
                             asio::use_awaitable);
  co_await getOn(s, im, target, auth, code, out);
}

}  // namespace

uint32_t ThinkHttpsBackend::contextWindow() {
  if (!valid_) return 0;
  std::lock_guard<std::mutex> g(windowMu_);
  const auto now = std::chrono::steady_clock::now();
  if (windowKnown_) return window_;
  if (windowAskedAt_ != std::chrono::steady_clock::time_point{} &&
      now - windowAskedAt_ < std::chrono::minutes(10))
    return 0;
  windowAskedAt_ = now;
  asio::io_context ioc;
  unsigned code = 0;
  std::string body;
  bool failed = false;
  const std::string auth = cfg_.apiKey.empty() ? std::string() : ("Bearer " + cfg_.apiKey);
  asio::co_spawn(ioc,
                 getAsync(*impl_, impl_->ctx.get(), now + std::chrono::seconds(5),
                          impl_->prefix + "/models", auth, code,
                          body),
                 [&failed](std::exception_ptr e) { failed = e != nullptr; });
  ioc.run();
  if (failed || code != 200) return 0;   // ask again later
  window_ = thinkModelWindow(body, cfg_.model);
  windowKnown_ = true;
  return window_;
}

ThinkHttpsBackend::ThinkHttpsBackend(ThinkHttpsConfig cfg)
    : cfg_(std::move(cfg)), impl_(std::make_unique<Impl>()) {
  std::string prefix;
  if (!thinkParseBaseUrl(cfg_.baseUrl, impl_->tls, impl_->host, impl_->port,
                         prefix))
    return;
  impl_->prefix = prefix;
  impl_->target = prefix + "/chat/completions";
  if (impl_->tls) {
    try {
      impl_->ctx = std::make_unique<asio::ssl::context>(
          asio::ssl::context::tls_client);
      impl_->ctx->set_default_verify_paths();
      impl_->ctx->set_verify_mode(asio::ssl::verify_peer);
    } catch (const std::exception&) {
      return;
    }
  }
  valid_ = true;
}

ThinkHttpsBackend::~ThinkHttpsBackend() = default;

ThinkOutcome ThinkHttpsBackend::run(
    const ThinkInput& input, uint32_t maxOut, const std::atomic<bool>& stop,
    const std::function<bool(std::string_view)>& onText) {
  ThinkOutcome fail;
  fail.status = CES_ERROR_DISABLED;
  if (!valid_) return fail;

  const auto deadline = std::chrono::steady_clock::now() + cfg_.timeout;
  asio::io_context ioc;
  Call c;
  c.stop = &stop;
  c.onText = &onText;
  asio::co_spawn(
      ioc,
      callAsync(*impl_, impl_->ctx.get(), deadline,
                cfg_.apiKey.empty() ? std::string() : ("Bearer " + cfg_.apiKey),
                thinkRequestJson(cfg_.model, input, maxOut, cfg_.reasoning,
                                 cfg_.baseUrl, cfg_.reasoningEffort),
                c),
      [&c, deadline](std::exception_ptr e) {
        c.finished = true;
        if (!e) return;
        try {
          std::rethrow_exception(e);
        } catch (const boost::system::system_error& se) {
          const bool late = std::chrono::steady_clock::now() >= deadline ||
                            se.code() == beast::error::timeout;
          c.out.status = late ? CES_ERROR_TIMEOUT : CES_ERROR_INTERNAL;
          c.out.detail = se.code().message();
        } catch (const std::exception& ex) {
          c.out.status = CES_ERROR_INTERNAL;
          c.out.detail = ex.what();
        }
        // For the estimate, when the stream broke before its usage report.
        c.out.outBytes = c.parser.textBytes() + c.parser.reasoningBytes() +
                         c.parser.toolBytes();
        if (c.parser.hasUsage()) {
          c.out.usage = c.parser.usage();
          c.out.billing = ThinkOutcome::kUsage;
        }
      });
  while (!c.finished) {
    ioc.run_for(std::chrono::milliseconds(100));
    if (ioc.stopped() && !c.finished) ioc.restart();
    // On each turn, not once. A cancel ends only what waits now: a connect goes
    // on with the next address, and a read that just ended with the next read.
    if (stop.load() && !c.finished && c.low) {
      // This thread runs the io_context, so the socket is safe to touch.
      // c.low is set only while the coroutine that owns the stream lives.
      c.low->cancel();
    }
  }
  return c.out;
}

namespace {

std::string readThinkKeyFile(const std::string& path) {
  std::ifstream f(path);
  if (!f) return {};
  std::stringstream ss;
  ss << f.rdbuf();
  std::string k = ss.str();
  const char* ws = " \t\r\n";
  size_t a = k.find_first_not_of(ws);
  if (a == std::string::npos) return {};
  size_t b = k.find_last_not_of(ws);
  return k.substr(a, b - a + 1);
}

}  // namespace

std::shared_ptr<ThinkHttpsBackend> makeThinkHttpsBackend(
    const std::string& baseUrl, const std::string& model,
    const std::string& apiKeyFile, bool reasoning,
    const std::string& reasoningEffort, uint32_t timeoutSecs,
    const char* logTag) {
  const char* tag = (logTag && *logTag) ? logTag : "think";
  if (baseUrl.empty()) return nullptr;
  bool urlTls = true;
  std::string urlHost, urlPort, urlPrefix;
  const bool parsedUrl =
      thinkParseBaseUrl(baseUrl, urlTls, urlHost, urlPort, urlPrefix);
  const bool isLocalHttp =
      parsedUrl && !urlTls &&
      (urlHost == "127.0.0.1" || urlHost == "localhost" || urlHost == "::1");
  if (apiKeyFile.empty() && !isLocalHttp) return nullptr;

  std::string key;
  if (!apiKeyFile.empty()) {
    key = readThinkKeyFile(apiKeyFile);
    if (key.empty()) {
      LOGWARNING << tag << ": API key file unreadable or empty; backend disabled"
                 << SVAR(apiKeyFile);
      return nullptr;
    }
  }
  ThinkHttpsConfig hc;
  hc.baseUrl = baseUrl;
  hc.apiKey = std::move(key);
  hc.model = model;
  hc.reasoning = reasoning;
  hc.reasoningEffort = reasoningEffort;
  hc.timeout = std::chrono::seconds(timeoutSecs > 0 ? timeoutSecs : 300);
  auto b = std::make_shared<ThinkHttpsBackend>(std::move(hc));
  if (!b->valid()) {
    LOGWARNING << tag << ": bad base_url or TLS init failed; backend disabled"
               << SVAR(baseUrl);
    return nullptr;
  }
  LOGINFO << tag << ": backend ready" << SVAR(baseUrl) << SVAR(model);
  return b;
}

}  // namespace ces

#endif  // CES_THINK || CES_THINK_HTTPS
