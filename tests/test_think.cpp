// builtin:think tests. The pure helpers (request JSON, SSE parser, base URL,
// UTF-8 check, prices), then the verb end to end over a real CesPlex channel
// with a scripted backend (no network): the streamed reply, the hold and the
// refund, the refusals, the concurrency cap, and stop with a call in flight.

#define BOOST_TEST_DYN_LINK
#include "test_common.h"
#include "test_compute_wait.h"

#include <ces/account.h>
#include <ces/cesplex/meter.h>
#include <ces/cesplex/session.h>
#include <ces/client.h>
#include <ces/keys.h>
#include <ces/server.h>
#include <ces/l2/think_backend.h>
#include <ces/l2/think_client.h>
#include <ces/l2/think_handler.h>
#ifdef CES_THINK
#include <ces/l2/think_https.h>
#endif

#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/read_until.hpp>
#include <boost/asio/streambuf.hpp>
#include <boost/asio/write.hpp>
#include <boost/test/unit_test.hpp>

#include <atomic>
#include <cstdio>
#include <fstream>
#include <future>
#include <chrono>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace ces;

namespace {

// ---------------------------------------------------------------------------
// A scripted backend.
// ---------------------------------------------------------------------------
struct ScriptBackend : ThinkBackend {
  std::vector<std::string> pieces{"Hel", "lo, ", "world."};
  ThinkUsage usage{100, 40, 3};
  ThinkOutcome::Billing billing = ThinkOutcome::kUsage;
  uint8_t status = CES_OK;
  bool block = false;              // wait for `stop` or `release`
  ThinkOutcome::Billing stopBilling = ThinkOutcome::kNone;   // at a stop
  bool pause = false;              // the same after the first piece
  bool throwOdd = false;           // throw a value that is no std::exception
  uint64_t outBytes = 0;           // ThinkOutcome::outBytes to report
  std::atomic<bool> release{false};
  std::atomic<bool> entered{false};
  std::atomic<int> calls{0};
  std::mutex mu;
  std::string lastPrompt;
  bool lastChat = false;
  uint32_t lastMaxOut = 0;
  ThinkChatEnd chat;               // ThinkOutcome::chat to report
  uint32_t window = 0;             // what contextWindow() states

  uint32_t contextWindow() override { return window; }

  ThinkOutcome run(const ThinkInput& input, uint32_t maxOut,
                   const std::atomic<bool>& stop,
                   const std::function<bool(std::string_view)>& onText)
      override {
    ++calls;
    {
      std::lock_guard<std::mutex> lk(mu);
      lastPrompt = input.text;
      lastChat = input.chat;
      lastMaxOut = maxOut;
    }
    entered = true;
    if (throwOdd) throw 42;
    ThinkOutcome o;
    o.outBytes = outBytes;
    const auto wait = [&] {
      waitUntil([&] { return stop.load() || release.load(); });
    };
    if (block) {
      wait();
      if (stop.load()) {
        o.status = CES_ERROR_INTERNAL;
        o.billing = stopBilling;
        return o;
      }
    }
    for (size_t i = 0; i < pieces.size(); ++i) {
      if (!onText(pieces[i])) {
        o.status = CES_ERROR_INTERNAL;
        o.billing = ThinkOutcome::kEstimate;
        return o;
      }
      if (i == 0 && pause) wait();
    }
    o.status = status;
    o.billing = billing;
    o.usage = usage;
    o.chat = chat;
    return o;
  }
};

// Fees: 1 raw unit per uncached input token, 0.1 per cached input token,
// 2 per output token.
constexpr uint64_t kFeeIn = 1'000'000;
constexpr uint64_t kFeeCachedIn = 100'000;
constexpr uint64_t kFeeOut = 2'000'000;
constexpr uint32_t kMaxOut = 1000;
constexpr uint32_t kMaxInput = 4096;

struct ThinkFixture {
  fs::path dir;
  std::unique_ptr<CesServer> server;
  std::unique_ptr<CesClient> client;
  uint16_t rpcPort = 0;
  KeyPair ownerKey;
  std::shared_ptr<ScriptBackend> backend = std::make_shared<ScriptBackend>();

  ThinkFixture() : ThinkFixture(10'000'000, kFeeIn, kFeeOut, 8, true) {}
  ThinkFixture(int64_t fund, uint64_t feeIn, uint64_t feeOut,
               uint32_t maxConcurrent, bool withBackend,
               uint64_t subsidyBudget = 0, uint32_t idleSecs = 0,
               int64_t feeQuery = 0) {
    blog::init();
    blog::set_level(blog::fatal);
    dir = makeUniqueTempDir("thinkh");
    minx::Hash priv;
    priv.fill(0xE9);
    CesConfig cfg = makeTestConfig(dir, priv,
                                   std::numeric_limits<uint64_t>::max());
    cfg.rpcPort = 0;
    cfg.rpcAutoPort = true;
    cfg.cesplexMounts = {{"/ces/think/1", "builtin:think"}};
    cfg.feeQuery = feeQuery;
    cfg.thinkFeeIn = feeIn;
    cfg.thinkFeeCachedIn = kFeeCachedIn;
    cfg.thinkFeeOut = feeOut;
    cfg.thinkMaxOutTokens = kMaxOut;
    cfg.thinkMaxInputBytes = kMaxInput;
    cfg.thinkMaxConcurrent = maxConcurrent;
    cfg.thinkSubsidyBudget = subsidyBudget;
    cfg.thinkSubsidyTauSecs = 3600;
    cfg.thinkSubsidyFloorBp = 1;
    if (idleSecs > 0) cfg.rpcRudpChannelIdleSecs = idleSecs;
    server = std::make_unique<CesServer>(cfg);
    uint16_t mainPort = server->start(0);
    rpcPort = server->_rpcBoundPort();
    BOOST_REQUIRE(server->thinkHandler() != nullptr);
    if (withBackend) server->thinkHandler()->_testSetBackend(backend);
    server->_brr(ownerKey.getPublicKeyAsHash(), fund);
    boost::asio::ip::udp::endpoint ep(
      boost::asio::ip::address_v6::loopback(), mainPort);
    client = std::make_unique<CesClient>(ep, false);
    client->start(0);
    client->setKey(ownerKey);
    client->connect();
    // _brr lands on the logic strand; wait for the fund.
    BOOST_REQUIRE(waitUntil([&] { return balance() == fund; }));
  }
  ~ThinkFixture() {
    backend->release = true;
    if (client) client->stop();
    if (server) server->stop();
    boost::system::error_code ec;
    fs::remove_all(dir, ec);
  }

  void open(CesThinkClient& tc) {
    tc.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
    CES_REQUIRE_OK(tc.connect("localhost", rpcPort, ownerKey));
  }
  int64_t balance() {
    int64_t bal = 0;
    uint32_t nonce = 0;
    client->queryAccount(Account::getMapKey(ownerKey.getPublicKeyAsHash()),
                         bal, nonce);
    return bal;
  }
  // Wait for the balance to reach `want` (the fee_query and the settle
  // land on the logic strand).
  bool waitBalance(int64_t want) {
    return waitUntil([&] { return balance() == want; });
  }
  ThinkFees fees() const { return ThinkFees{kFeeIn, kFeeCachedIn, kFeeOut}; }
};

struct ThinkBrokeFixture : ThinkFixture {
  ThinkBrokeFixture() : ThinkFixture(1000, kFeeIn, kFeeOut, 8, true) {}
};
struct ThinkNoBackendFixture : ThinkFixture {
  ThinkNoBackendFixture() : ThinkFixture(10'000'000, kFeeIn, kFeeOut, 8, false) {}
};
struct ThinkFreeFixture : ThinkFixture {
  ThinkFreeFixture() : ThinkFixture(10'000'000, 0, 0, 8, true) {}
};
// Subsidy on, at rest. The fund (1000) is below the full hold (2066).
struct ThinkSubsidyFixture : ThinkFixture {
  ThinkSubsidyFixture()
      : ThinkFixture(1000, kFeeIn, kFeeOut, 8, true, 1'000'000'000) {}
};
// The server drops a channel after 1 s with no traffic.
struct ThinkShortIdleFixture : ThinkFixture {
  ThinkShortIdleFixture()
      : ThinkFixture(10'000'000, kFeeIn, kFeeOut, 8, true, 0, 1) {}
};
// Each THINK pays fee_query 5.
struct ThinkFeeQueryFixture : ThinkFixture {
  ThinkFeeQueryFixture()
      : ThinkFixture(10'000'000, kFeeIn, kFeeOut, 8, true, 0, 0, 5) {}
};
// Subsidy on, at rest, with a budget of 4000: more than the expected cost
// of a 3000-byte prompt (3064), less than its hold (5064).
struct ThinkSmallBudgetFixture : ThinkFixture {
  ThinkSmallBudgetFixture()
      : ThinkFixture(10'000'000, kFeeIn, kFeeOut, 8, true, 4000) {}
};
struct ThinkOneSlotFixture : ThinkFixture {
  ThinkOneSlotFixture() : ThinkFixture(10'000'000, kFeeIn, kFeeOut, 1, true) {}
};

// A DeepSeek stream as the API sends it: a role chunk, reasoning deltas,
// content deltas, a usage chunk, [DONE].
const std::string kSse =
  "data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\","
  "\"content\":null,\"reasoning_content\":\"\"},\"finish_reason\":null}],"
  "\"usage\":null}\n\n"
  ": keep-alive\n\n"
  "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":null,"
  "\"reasoning_content\":\"We need\"},\"finish_reason\":null}],"
  "\"usage\":null}\n\n"
  "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hi\","
  "\"reasoning_content\":null},\"finish_reason\":null}],\"usage\":null}\n\n"
  "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\" th\\u00e9re\\n\","
  "\"reasoning_content\":null},\"finish_reason\":null}],\"usage\":null}\n\n"
  "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"\","
  "\"reasoning_content\":null},\"finish_reason\":\"stop\"}],\"usage\":"
  "{\"prompt_tokens\":36,\"completion_tokens\":57,\"total_tokens\":93,"
  "\"prompt_tokens_details\":{\"cached_tokens\":0},"
  "\"completion_tokens_details\":{\"reasoning_tokens\":53},"
  "\"prompt_cache_hit_tokens\":32,\"prompt_cache_miss_tokens\":4}}\n\n"
  "data: [DONE]\n\n";

// A stream that ends in two tool calls, with the arguments of the first in
// parts, as the API sends them.
const std::string kToolSse =
  R"(data: {"choices":[{"index":0,"delta":{"role":"assistant","content":"Let me look."},"finish_reason":null}]})" "\n\n"
  R"(data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_a","type":"function","function":{"name":"shell","arguments":""}}]},"finish_reason":null}]})" "\n\n"
  R"(data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"command\":"}}]},"finish_reason":null}]})" "\n\n"
  R"(data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"ls -l\"}"}}]},"finish_reason":null}]})" "\n\n"
  R"(data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"call_b","type":"function","function":{"name":"shell","arguments":"{\"command\":\"pwd\"}"}}]},"finish_reason":null}]})" "\n\n"
  R"(data: {"choices":[{"index":0,"delta":{"content":null,"tool_calls":null},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":50,"completion_tokens":20}})" "\n\n"
  "data: [DONE]\n\n";

// The two calls of kToolSse, joined.
const std::string kToolCalls =
  R"([{"id":"call_a","type":"function","function":{"name":"shell","arguments":"{\"command\":\"ls -l\"}"}},)"
  R"({"id":"call_b","type":"function","function":{"name":"shell","arguments":"{\"command\":\"pwd\"}"}}])";

const std::string kChatRequest =
  R"({"messages":[{"role":"system","content":"Be short."},{"role":"user","content":"hi"}],)"
  R"("tools":[{"type":"function","function":{"name":"shell"}}]})";

// A sink that keeps the status of finish.
struct StatusSink : ThinkSink {
  std::promise<uint8_t> done;
  bool open() override { return true; }
  void piece(std::string_view) override {}
  void finish(uint8_t status, uint64_t, const std::string&, uint8_t) override {
    done.set_value(status);
  }
};

}  // namespace

// ===========================================================================
// Pure helpers
// ===========================================================================

BOOST_AUTO_TEST_SUITE(ThinkHelperTests)

BOOST_AUTO_TEST_CASE(Sse_WholeAndEveryByteSplit) {
  for (size_t step : {kSse.size(), size_t(1), size_t(7), size_t(64)}) {
    ThinkSseParser p;
    std::string text;
    for (size_t i = 0; i < kSse.size(); i += step) {
      BOOST_REQUIRE(p.feed(std::string_view(kSse).substr(i, step),
                           [&](std::string_view t) {
                             text.append(t);
                             return true;
                           }));
    }
    BOOST_CHECK_EQUAL(text, "Hi th\xc3\xa9re\n");   // reasoning skipped
    BOOST_CHECK(p.done());
    BOOST_CHECK(p.hasUsage());
    BOOST_CHECK_EQUAL(p.usage().promptTokens, 36u);
    BOOST_CHECK_EQUAL(p.usage().cachedTokens, 32u);
    BOOST_CHECK_EQUAL(p.usage().outputTokens, 57u);
    BOOST_CHECK(p.error().empty());
  }
}

BOOST_AUTO_TEST_CASE(Sse_CrlfAndCachedTokensDetail) {
  const std::string s =
    "data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\r\n\r\n"
    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":10,"
    "\"completion_tokens\":2,\"prompt_tokens_details\":{\"cached_tokens\":6}}}"
    "\r\n\r\ndata: [DONE]\r\n\r\n";
  ThinkSseParser p;
  std::string text;
  BOOST_REQUIRE(p.feed(s, [&](std::string_view t) { text.append(t); return true; }));
  BOOST_CHECK_EQUAL(text, "a");
  BOOST_CHECK(p.done());
  BOOST_CHECK_EQUAL(p.usage().cachedTokens, 6u);
}

BOOST_AUTO_TEST_CASE(Sse_StopAndErrorAndMalformed) {
  ThinkSseParser stopP;
  int n = 0;
  BOOST_REQUIRE(stopP.feed(kSse, [&](std::string_view) { ++n; return false; }));
  BOOST_CHECK_EQUAL(n, 1);
  BOOST_CHECK(stopP.stopped());

  ThinkSseParser errP;
  BOOST_REQUIRE(errP.feed("data: {\"error\":{\"message\":\"overloaded\"}}\n\n",
                          [](std::string_view) { return true; }));
  BOOST_CHECK_EQUAL(errP.error(), "overloaded");

  ThinkSseParser badP;
  BOOST_CHECK(!badP.feed("data: {not json\n\n",
                         [](std::string_view) { return true; }));
}

// After onText says stop, the parser sends no more text, but it still reads
// the usage and the end of the stream, so the call is billed by usage.
BOOST_AUTO_TEST_CASE(Sse_StoppedReaderStillReadsUsage) {
  for (size_t step : {kSse.size(), size_t(1), size_t(13)}) {
    ThinkSseParser p;
    int n = 0;
    for (size_t i = 0; i < kSse.size(); i += step)
      BOOST_REQUIRE(p.feed(std::string_view(kSse).substr(i, step),
                           [&](std::string_view) { ++n; return false; }));
    BOOST_CHECK_EQUAL(n, 1);
    BOOST_CHECK(p.stopped());
    BOOST_CHECK(p.done());
    BOOST_REQUIRE(p.hasUsage());
    BOOST_CHECK_EQUAL(p.usage().promptTokens, 36u);
    BOOST_CHECK_EQUAL(p.usage().outputTokens, 57u);
  }
}

// Reasoning text is counted for the estimate, and is not reply text.
BOOST_AUTO_TEST_CASE(Sse_CountsReasoningBytes) {
  ThinkSseParser p;
  std::string text;
  BOOST_REQUIRE(p.feed(kSse, [&](std::string_view t) { text.append(t); return true; }));
  BOOST_CHECK_EQUAL(p.reasoningBytes(), 7u);   // "We need"
  BOOST_CHECK_EQUAL(p.textBytes(), text.size());
}

// Bytes with no event end are not buffered without bound.
BOOST_AUTO_TEST_CASE(Sse_UnboundedEventIsMalformed) {
  ThinkSseParser p;
  const std::string junk(256 * 1024, 'x');
  bool ok = true;
  for (int i = 0; i < 5 && ok; ++i)
    ok = p.feed(junk, [](std::string_view) { return true; });
  BOOST_CHECK(!ok);
}

BOOST_AUTO_TEST_CASE(RequestJson_FieldsAndEscapes) {
  std::string j = thinkRequestJson("deepseek-flash", {"say \"hi\"\n"}, 77, false);
  BOOST_CHECK(j.find("\"model\":\"deepseek-flash\"") != std::string::npos);
  BOOST_CHECK(j.find("\"role\":\"user\"") != std::string::npos);
  BOOST_CHECK(j.find("\"content\":\"say \\\"hi\\\"\\n\"") != std::string::npos);
  BOOST_CHECK(j.find("\"max_tokens\":77") != std::string::npos);
  BOOST_CHECK(j.find("\"stream\":true") != std::string::npos);
  BOOST_CHECK(j.find("\"include_usage\":true") != std::string::npos);
  BOOST_CHECK(j.find("\"type\":\"disabled\"") != std::string::npos);
  BOOST_CHECK(thinkRequestJson("m", {"x"}, 1, true).find("\"type\":\"enabled\"") !=
              std::string::npos);
}

BOOST_AUTO_TEST_CASE(RequestJson_GeminiAndOpenAiDialects) {
  const std::string gemini = "https://generativelanguage.googleapis.com/v1beta/openai";
  const std::string deepseek = "https://api.deepseek.com";
  const std::string local = "http://127.0.0.1:8080/v1";

  // DeepSeek keeps its "thinking" object.
  std::string ds = thinkRequestJson("deepseek-chat", {"hi"}, 32, false, deepseek);
  BOOST_CHECK(ds.find("\"thinking\":{\"type\":\"disabled\"}") != std::string::npos);
  BOOST_CHECK(ds.find("\"reasoning_effort\"") == std::string::npos);

  // Gemini and generic OpenAI endpoints omit DeepSeek's "thinking" field.
  std::string g0 = thinkRequestJson("gemini-2.5-flash", {"hi"}, 32, false, gemini);
  BOOST_CHECK(g0.find("\"thinking\"") == std::string::npos);
  BOOST_CHECK(g0.find("\"reasoning_effort\"") == std::string::npos);

  // reasoning=true maps to standard reasoning_effort on non-DeepSeek endpoints.
  std::string g1 = thinkRequestJson("gemini-2.5-pro", {"hi"}, 32, true, gemini);
  BOOST_CHECK(g1.find("\"thinking\"") == std::string::npos);
  BOOST_CHECK(g1.find("\"reasoning_effort\":\"medium\"") != std::string::npos);

  // Explicit reasoning_effort overrides everything cleanly.
  std::string g2 = thinkRequestJson("gemini-3-pro", {"hi"}, 32, false, gemini, "low");
  BOOST_CHECK(g2.find("\"thinking\"") == std::string::npos);
  BOOST_CHECK(g2.find("\"reasoning_effort\":\"low\"") != std::string::npos);

  std::string loc = thinkRequestJson("qwen", {"hi"}, 32, false, local);
  BOOST_CHECK(loc.find("\"thinking\"") == std::string::npos);

  // OpenAI has its own name for the longest reply. Its reasoning models refuse
  // the old one.
  for (const char* url : {"https://api.openai.com/v1", "https://eu.api.openai.com/v1"}) {
    const std::string oa = thinkRequestJson("gpt-5", {"hi"}, 32, false, url, "low");
    BOOST_CHECK(oa.find("\"max_completion_tokens\":32") != std::string::npos);
    BOOST_CHECK(oa.find("\"max_tokens\"") == std::string::npos);
    BOOST_CHECK(oa.find("\"reasoning_effort\":\"low\"") != std::string::npos);
  }
  for (const std::string& url : {std::string(gemini), std::string(deepseek), std::string(local),
                                 std::string("https://notopenai.com/v1")})
    BOOST_CHECK(thinkRequestJson("m", {"hi"}, 32, false, url).find("\"max_tokens\":32") !=
                std::string::npos);
}

BOOST_AUTO_TEST_CASE(ErrorMessage_JsonOrRaw) {
  BOOST_CHECK_EQUAL(
    thinkErrorMessage("{\"error\":{\"message\":\"bad key\",\"type\":\"x\"}}"),
    "bad key");
  BOOST_CHECK_EQUAL(
    thinkErrorMessage("[{\"error\":{\"code\":400,\"message\":\"Unknown name\"}}]"),
    "Unknown name");
  BOOST_CHECK_EQUAL(thinkErrorMessage("plain text"), "plain text");
}

BOOST_AUTO_TEST_CASE(BaseUrl_Parse) {
  bool tls = false;
  std::string h, p, pre;
  BOOST_REQUIRE(thinkParseBaseUrl("https://api.deepseek.com", tls, h, p, pre));
  BOOST_CHECK(tls);
  BOOST_CHECK_EQUAL(h, "api.deepseek.com");
  BOOST_CHECK_EQUAL(p, "443");
  BOOST_CHECK_EQUAL(pre, "");
  BOOST_REQUIRE(thinkParseBaseUrl("http://localhost:8080/v1/", tls, h, p, pre));
  BOOST_CHECK(!tls);
  BOOST_CHECK_EQUAL(h, "localhost");
  BOOST_CHECK_EQUAL(p, "8080");
  BOOST_CHECK_EQUAL(pre, "/v1");
  BOOST_CHECK(!thinkParseBaseUrl("ftp://x", tls, h, p, pre));
  BOOST_CHECK(!thinkParseBaseUrl("https://", tls, h, p, pre));
  BOOST_CHECK(!thinkParseBaseUrl("https://h:x1/", tls, h, p, pre));
}

// The model list of DeepSeek's API (its documented example): the window of
// the configured model. There is no standard field; other lists give 0.
BOOST_AUTO_TEST_CASE(ModelWindow_FromTheModelList) {
  const std::string list = R"({"object":"list","data":[
    {"id":"deepseek-flash","object":"model","owned_by":"deepseek",
     "context_window":1048576,"max_output_tokens":393216},
    {"id":"deepseek-v4-pro","object":"model","owned_by":"deepseek",
     "context_window":1048576,"max_output_tokens":393216}]})";
  BOOST_CHECK_EQUAL(thinkModelWindow(list, "deepseek-flash"), 1048576u);
  BOOST_CHECK_EQUAL(thinkModelWindow(list, "other-model"), 0u);
  BOOST_CHECK_EQUAL(thinkModelWindow(R"({"data":[{"id":"gpt-x","object":"model"}]})", "gpt-x"), 0u);
  BOOST_CHECK_EQUAL(thinkModelWindow("not json", "deepseek-flash"), 0u);
  BOOST_CHECK_EQUAL(thinkModelWindow(R"({"data":{}})", "deepseek-flash"), 0u);
}

// The operator's ceiling only lowers the API's window, and stands in for it
// when the API states none.
BOOST_AUTO_TEST_CASE(ModelWindow_CeilingOnlyLowers) {
  BOOST_CHECK_EQUAL(thinkWindow(0, 0), 0u);
  BOOST_CHECK_EQUAL(thinkWindow(0, 1048576), 1048576u);
  BOOST_CHECK_EQUAL(thinkWindow(200000, 1048576), 200000u);
  BOOST_CHECK_EQUAL(thinkWindow(2000000, 1048576), 1048576u);
  BOOST_CHECK_EQUAL(thinkWindow(200000, 0), 200000u);
}

BOOST_AUTO_TEST_CASE(Utf8_Check) {
  BOOST_CHECK(thinkValidUtf8("plain"));
  BOOST_CHECK(thinkValidUtf8("ol\xc3\xa1 \xe2\x82\xac \xf0\x9f\x9a\x80"));
  BOOST_CHECK(!thinkValidUtf8("\xff"));
  BOOST_CHECK(!thinkValidUtf8("\xc3"));               // cut short
  BOOST_CHECK(!thinkValidUtf8("\xc0\xaf"));           // overlong
  BOOST_CHECK(!thinkValidUtf8("\xed\xa0\x80"));       // surrogate
  BOOST_CHECK(!thinkValidUtf8("\xf4\x90\x80\x80"));   // past U+10FFFF
}

BOOST_AUTO_TEST_CASE(Prices_RoundUpAndHoldCoversUsage) {
  ThinkFees f{kFeeIn, kFeeCachedIn, kFeeOut};
  // 60 uncached + 40 cached * 0.1 + 3 out * 2 = 60 + 4 + 6.
  BOOST_CHECK_EQUAL(thinkCost(f, ThinkUsage{100, 40, 3}), 70u);
  // 0.1 rounds up to 1.
  BOOST_CHECK_EQUAL(thinkCost(f, ThinkUsage{1, 1, 0}), 1u);
  BOOST_CHECK_EQUAL(thinkCost(f, ThinkUsage{0, 0, 0}), 0u);
  // Cached never counts above the prompt.
  BOOST_CHECK_EQUAL(thinkCost(f, ThinkUsage{10, 50, 0}), 1u);
  BOOST_CHECK_EQUAL(thinkHold(f, 8, 1000), (8 + kThinkPromptOverhead) + 2000);
  // The estimate counts each prompt byte as a token, as the hold does: a
  // caller can make text that is one token per byte. The reply counts one
  // token per 3 bytes.
  BOOST_CHECK_EQUAL(thinkEstimate(f, 30, 9),
                    (30 + kThinkPromptOverhead) + 2 * 4);
  // Huge values clamp, never wrap.
  ThinkFees big{UINT64_MAX, UINT64_MAX, UINT64_MAX};
  BOOST_CHECK_EQUAL(thinkHold(big, UINT32_MAX, UINT32_MAX), UINT64_MAX);
}

// The tool call deltas join into whole calls, by index, in any split.
BOOST_AUTO_TEST_CASE(Sse_JoinsToolCalls) {
  for (size_t step : {kToolSse.size(), size_t(1), size_t(9)}) {
    ThinkSseParser p;
    std::string text;
    for (size_t i = 0; i < kToolSse.size(); i += step)
      BOOST_REQUIRE(p.feed(std::string_view(kToolSse).substr(i, step),
                           [&](std::string_view t) {
                             text.append(t);
                             return true;
                           }));
    BOOST_CHECK_EQUAL(text, "Let me look.");
    BOOST_CHECK(p.done());
    const ThinkChatEnd e = p.chatEnd();
    BOOST_CHECK_EQUAL(e.toolCalls, kToolCalls);
    BOOST_CHECK_EQUAL(e.finishReason, "tool_calls");
    BOOST_CHECK(e.reasoning.empty());
    BOOST_CHECK_EQUAL(p.toolBytes(), 46u);   // the names and the arguments
  }
  // A plain reply has no calls, and keeps its reasoning.
  ThinkSseParser p;
  BOOST_REQUIRE(p.feed(kSse, [](std::string_view) { return true; }));
  const ThinkChatEnd e = p.chatEnd();
  BOOST_CHECK(e.toolCalls.empty());
  BOOST_CHECK_EQUAL(e.reasoning, "We need");
  BOOST_CHECK_EQUAL(e.finishReason, "stop");
}

BOOST_AUTO_TEST_CASE(Sse_PreservesExtraContentThoughtSignature) {
  const std::string sse =
    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_g1\","
    "\"type\":\"function\",\"function\":{\"name\":\"shell\",\"arguments\":\"{\\\"command\\\":\\\"ls\\\"}\"},"
    "\"extra_content\":{\"google\":{\"thought_signature\":\"SIG123\"}}}]},\"finish_reason\":\"tool_calls\"}]}\n\n"
    "data: [DONE]\n\n";
  ThinkSseParser p;
  BOOST_REQUIRE(p.feed(sse, [](std::string_view) { return true; }));
  BOOST_CHECK(p.done());
  const ThinkChatEnd end = p.chatEnd();
  BOOST_CHECK(end.toolCalls.find("\"extra_content\":{\"google\":{\"thought_signature\":\"SIG123\"}}") !=
              std::string::npos);
  // Round-trip through thinkChatCheck and thinkRequestJson.
  const std::string nextReq =
    R"({"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":null,"tool_calls":)" +
    end.toolCalls + R"(},{"role":"tool","tool_call_id":"call_g1","content":"ok"}]})";
  std::string clean, why;
  BOOST_REQUIRE_MESSAGE(thinkChatCheck(nextReq, clean, &why), why);
  BOOST_CHECK(clean.find("\"extra_content\":{\"google\":{\"thought_signature\":\"SIG123\"}}") !=
              std::string::npos);
  const std::string body = thinkRequestJson("gemini-3-pro", {clean, true}, 64, false,
    "https://generativelanguage.googleapis.com/v1beta/openai");
  BOOST_CHECK(body.find("\"thought_signature\":\"SIG123\"") != std::string::npos);
  BOOST_CHECK(body.find("\"thinking\"") == std::string::npos);
  // Non-object extra_content is rejected.
  BOOST_CHECK(!thinkChatCheck(
    R"({"messages":[{"role":"assistant","content":null,"tool_calls":[{"id":"c1","function":{"name":"shell","arguments":"{}"},"extra_content":"bad"}]}]})",
    clean, &why));
}

BOOST_AUTO_TEST_CASE(Sse_BadToolDeltaIsMalformed) {
  for (std::string ev : {
           R"(data: {"choices":[{"delta":{"tool_calls":{"index":0}}}]})",
           R"(data: {"choices":[{"delta":{"tool_calls":[7]}}]})",
           R"(data: {"choices":[{"delta":{"tool_calls":[{"index":-1}]}}]})",
           R"(data: {"choices":[{"delta":{"tool_calls":[{"index":100000}]}}]})"}) {
    ThinkSseParser p;
    BOOST_CHECK_MESSAGE(!p.feed(ev + "\n\n", [](std::string_view) { return true; }), ev);
  }
}

// The check keeps the known fields of a chat request, in a fixed order. A
// second check leaves the clean form as it is.
BOOST_AUTO_TEST_CASE(ChatCheck_KeepsTheKnownFieldsInOrder) {
  const std::string req =
    R"({"tool_choice":"auto","tools":[{"function":{"parameters":{"type":"object"},)"
    R"("name":"shell","description":"Run it."},"type":"function"}],)"
    R"("messages":[{"content":"Be short.","role":"system"},{"role":"user","content":"hi"},)"
    R"({"role":"assistant","content":null,"reasoning_content":"think","tool_calls":)"
    R"([{"type":"function","id":"c1","function":{"arguments":"{}","name":"shell"}}]},)"
    R"({"role":"tool","tool_call_id":"c1","content":"ok"},)"
    R"({"role":"assistant","content":"done","tool_calls":[]}]})";
  std::string out, why;
  BOOST_REQUIRE_MESSAGE(thinkChatCheck(req, out, &why), why);
  BOOST_CHECK_EQUAL(out,
    R"({"messages":[{"role":"system","content":"Be short."},{"role":"user","content":"hi"},)"
    R"({"role":"assistant","content":null,"reasoning_content":"think","tool_calls":)"
    R"([{"id":"c1","type":"function","function":{"name":"shell","arguments":"{}"}}]},)"
    R"({"role":"tool","tool_call_id":"c1","content":"ok"},)"
    R"({"role":"assistant","content":"done"}],)"
    R"("tools":[{"type":"function","function":{"name":"shell","description":"Run it.",)"
    R"("parameters":{"type":"object"}}}],"tool_choice":"auto"})");
  std::string again;
  BOOST_REQUIRE(thinkChatCheck(out, again));
  BOOST_CHECK_EQUAL(again, out);
  // One function as the tool choice.
  BOOST_CHECK(thinkChatCheck(
    R"({"messages":[{"role":"user","content":"hi"}],"tool_choice":{"type":"function","function":{"name":"f"}}})",
    out));
}

BOOST_AUTO_TEST_CASE(ChatCheck_RefusesWithAReason) {
  const std::vector<std::pair<std::string, std::string>> bad = {
    {"not json", "not JSON"},
    {"[1]", "not a JSON object"},
    {R"({"messages":[]})", "no messages"},
    {R"({"tools":[]})", "no messages"},
    {R"({"messages":[{"role":"user","content":"hi"}],"model":"x"})", "other than messages"},
    {R"({"messages":[{"role":"user"}]})", "user message has no content"},
    {R"({"messages":[{"role":"user","content":[{"type":"text","text":"hi"}]}]})", "no content text"},
    {R"({"messages":[{"role":"user","content":"hi","name":"x"}]})", "unknown field"},
    {R"({"messages":[{"role":"robot","content":"hi"}]})", "unknown role \"robot\""},
    {R"({"messages":["hi"]})", "not an object"},
    {R"({"messages":[{"role":"assistant"}]})", "no content and no tool calls"},
    {R"({"messages":[{"role":"assistant","content":7}]})", "content is not text"},
    {R"({"messages":[{"role":"assistant","content":null,"tool_calls":[{"id":"c","function":{"name":"a b","arguments":"{}"}}]}]})", "bad name"},
    {R"({"messages":[{"role":"assistant","content":null,"tool_calls":[{"id":"c","function":{"name":"f","arguments":{}}}]}]})", "no arguments text"},
    {R"({"messages":[{"role":"assistant","content":null,"tool_calls":[{"function":{"name":"f","arguments":"{}"}}]}]})", "no id"},
    {R"({"messages":[{"role":"tool","content":"x"}]})", "no tool_call_id"},
    {R"({"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"f","parameters":[]}}]})", "parameters is not an object"},
    {R"({"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"web","function":{"name":"f"}}]})", "type is not"},
    {R"({"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":")" + std::string(65, 'n') + R"("}}]})", "bad name"},
    {R"({"messages":[{"role":"user","content":"hi"}],"tool_choice":"always"})", "tool_choice"},
  };
  for (const auto& [req, want] : bad) {
    std::string out, why;
    BOOST_CHECK_MESSAGE(!thinkChatCheck(req, out, &why), req);
    BOOST_CHECK_MESSAGE(why.find(want) != std::string::npos, req + " -> " + why);
  }
}

BOOST_AUTO_TEST_CASE(RequestJson_ChatSendsTheMessagesAndTools) {
  std::string clean;
  BOOST_REQUIRE(thinkChatCheck(kChatRequest, clean));
  BOOST_CHECK_EQUAL(thinkRequestJson("m", {clean, true}, 50, false),
    R"({"model":"m","messages":[{"role":"system","content":"Be short."},)"
    R"({"role":"user","content":"hi"}],"tools":[{"type":"function","function":)"
    R"({"name":"shell"}}],"max_tokens":50,"stream":true,"stream_options":)"
    R"({"include_usage":true},"thinking":{"type":"disabled"}})");
}

BOOST_AUTO_TEST_CASE(ChatEnd_JsonBothWays) {
  ThinkChatEnd e;
  e.toolCalls = kToolCalls;
  e.finishReason = "tool_calls";
  const std::string j = thinkChatEndJson(e);
  BOOST_CHECK_EQUAL(j, R"({"tool_calls":)" + kToolCalls + R"(,"finish_reason":"tool_calls"})");
  ThinkChatEnd back;
  BOOST_REQUIRE(thinkChatEndParse(j, back));
  BOOST_CHECK_EQUAL(back.toolCalls, kToolCalls);
  BOOST_CHECK_EQUAL(back.finishReason, "tool_calls");
  BOOST_CHECK(back.reasoning.empty());
  // No calls is an empty array, and the reasoning is there only when set.
  ThinkChatEnd plain;
  plain.finishReason = "stop";
  plain.reasoning = "r";
  BOOST_CHECK_EQUAL(thinkChatEndJson(plain),
                    R"({"tool_calls":[],"reasoning_content":"r","finish_reason":"stop"})");
  BOOST_CHECK_EQUAL(thinkChatReplyJson("hi", plain),
                    R"({"content":"hi","tool_calls":[],"reasoning_content":"r","finish_reason":"stop"})");
  BOOST_REQUIRE(thinkChatEndParse(R"({"tool_calls":[],"finish_reason":"stop"})", back));
  BOOST_CHECK(back.toolCalls.empty());
  BOOST_CHECK(!thinkChatEndParse("[]", back));
  BOOST_CHECK(!thinkChatEndParse(R"({"tool_calls":{}})", back));
  BOOST_CHECK(!thinkChatEndParse(R"({"finish_reason":1})", back));
}

// Some APIs send whole tool calls with no index. Each id is a call, and a
// delta with no id goes on the last one.
BOOST_AUTO_TEST_CASE(Sse_ToolCallsWithNoIndex) {
  const std::string a =
    R"({"id":"c1","type":"function","function":{"name":"shell","arguments":"{\"command\":\"ls\"}"}})";
  const std::string b =
    R"({"id":"c2","type":"function","function":{"name":"shell","arguments":"{\"command\":\"pwd\"}"}})";
  auto ev = [](const std::string& calls) {
    return "data: {\"choices\":[{\"delta\":{\"tool_calls\":[" + calls + "]}}]}\n\n";
  };
  auto calls = [](const std::string& sse) {
    ThinkSseParser p;
    BOOST_REQUIRE(p.feed(sse, [](std::string_view) { return true; }));
    return p.chatEnd().toolCalls;
  };
  const std::string both = "[" + a + "," + b + "]";
  BOOST_CHECK_EQUAL(calls(ev(a + "," + b)), both);
  BOOST_CHECK_EQUAL(calls(ev(a) + ev(b)), both);
  // The parts of one call.
  BOOST_CHECK_EQUAL(
    calls(ev(R"({"id":"c1","type":"function","function":{"name":"shell","arguments":"{\"command\":"}})") +
          ev(R"({"index":null,"function":{"arguments":"\"ls\"}"}})")),
    "[" + a + "]");
}

// Gemini and xAI count the reasoning tokens in the total only.
BOOST_AUTO_TEST_CASE(Sse_TheTotalHasTheReasoningTokens) {
  auto outputOf = [](const std::string& usage) {
    ThinkSseParser p;
    BOOST_REQUIRE(p.feed("data: {\"choices\":[],\"usage\":" + usage + "}\n\ndata: [DONE]\n\n",
                         [](std::string_view) { return true; }));
    BOOST_REQUIRE(p.hasUsage());
    BOOST_CHECK_EQUAL(p.usage().promptTokens, 32u);
    return p.usage().outputTokens;
  };
  BOOST_CHECK_EQUAL(outputOf(
    R"({"prompt_tokens":32,"completion_tokens":9,"total_tokens":135})"), 103u);
  // The total is the sum, or there is none.
  BOOST_CHECK_EQUAL(outputOf(
    R"({"prompt_tokens":32,"completion_tokens":9,"total_tokens":41})"), 9u);
  BOOST_CHECK_EQUAL(outputOf(R"({"prompt_tokens":32,"completion_tokens":9})"), 9u);
}

BOOST_AUTO_TEST_SUITE_END()

// ===========================================================================
// The verb, end to end
// ===========================================================================

BOOST_FIXTURE_TEST_SUITE(ThinkTests, ThinkFixture)

// The reply streams piece by piece, the server signs its hash, and the
// signer pays the cost of the reported usage, no more.
BOOST_AUTO_TEST_CASE(Think_StreamsAndChargesUsage) {
  CesThinkClient tc;
  open(tc);
  const int64_t before = balance();
  std::vector<std::string> got;
  std::string reply;
  uint64_t charged = 0;
  uint8_t rc = tc.think("hi there",
                        [&](std::string_view t) { got.emplace_back(t); },
                        reply, charged);
  CES_REQUIRE_OK(rc);
  BOOST_CHECK_EQUAL(reply, "Hello, world.");
  BOOST_REQUIRE_EQUAL(got.size(), 3u);
  BOOST_CHECK_EQUAL(got[0], "Hel");
  BOOST_CHECK_EQUAL(got[2], "world.");
  BOOST_CHECK_EQUAL(charged, thinkCost(fees(), backend->usage));
  BOOST_CHECK(waitBalance(before - static_cast<int64_t>(charged)));
  std::lock_guard<std::mutex> lk(backend->mu);
  BOOST_CHECK_EQUAL(backend->lastPrompt, "hi there");
  BOOST_CHECK_EQUAL(backend->lastMaxOut, kMaxOut);
}

// A caller that asks gets the report: what the call used, and the limits of
// the server. A caller that does not ask gets the old reply, on the same
// channel.
BOOST_AUTO_TEST_CASE(Think_ReportsUsageAndLimits) {
  CesThinkClient tc;
  open(tc);
  std::string reply;
  uint64_t charged = 0;
  ThinkReport rep;
  CES_REQUIRE_OK(tc.think("hi there", nullptr, reply, charged, {}, nullptr, &rep));
  BOOST_CHECK_EQUAL(reply, "Hello, world.");
  BOOST_CHECK_EQUAL(charged, thinkCost(fees(), backend->usage));
  BOOST_CHECK(rep.usageKnown);
  BOOST_CHECK_EQUAL(rep.usage.promptTokens, 100u);
  BOOST_CHECK_EQUAL(rep.usage.cachedTokens, 40u);
  BOOST_CHECK_EQUAL(rep.usage.outputTokens, 3u);
  BOOST_CHECK_EQUAL(rep.maxInputBytes, kMaxInput);
  BOOST_CHECK_EQUAL(rep.maxOutTokens, kMaxOut);
  BOOST_CHECK_EQUAL(rep.contextTokens, 0u);   // the API states none, no ceiling

  // The window that the model API states reaches the caller.
  backend->window = 1048576;
  CES_REQUIRE_OK(tc.think("window", nullptr, reply, charged, {}, nullptr, &rep));
  BOOST_CHECK_EQUAL(rep.contextTokens, 1048576u);

  uint8_t appendError = 0xff;
  CES_REQUIRE_OK(tc.think("again", nullptr, reply, charged, {}, &appendError));
  BOOST_CHECK_EQUAL(appendError, CES_OK);   // no report bit leaks into it

  // A call with no usage report from the backend: the limits, no usage.
  backend->billing = ThinkOutcome::kEstimate;
  CES_REQUIRE_OK(tc.think("estimate", nullptr, reply, charged, {}, nullptr, &rep));
  BOOST_CHECK(!rep.usageKnown);
  BOOST_CHECK_EQUAL(rep.maxOutTokens, kMaxOut);
}

// One channel serves many calls.
BOOST_AUTO_TEST_CASE(Think_ChannelLoops) {
  CesThinkClient tc;
  open(tc);
  for (int i = 0; i < 3; ++i) {
    std::string reply;
    uint64_t charged = 0;
    CES_REQUIRE_OK(tc.think("again", nullptr, reply, charged));
    BOOST_CHECK_EQUAL(reply, "Hello, world.");
  }
  BOOST_CHECK_EQUAL(backend->calls.load(), 3);
}

// A backend failure before billable work: an error status, a partial reply,
// and the whole hold back.
BOOST_AUTO_TEST_CASE(Think_FailureWithNoWorkIsFree) {
  backend->pieces = {"part"};
  backend->status = CES_ERROR_TIMEOUT;
  backend->billing = ThinkOutcome::kNone;
  CesThinkClient tc;
  open(tc);
  const int64_t before = balance();
  std::string reply;
  uint64_t charged = 0;
  uint8_t rc = tc.think("hello", nullptr, reply, charged);
  BOOST_CHECK_EQUAL(rc, CES_ERROR_TIMEOUT);
  BOOST_CHECK_EQUAL(reply, "part");
  BOOST_CHECK(waitBalance(before));
}

// A failure with no usage report is charged the size estimate.
BOOST_AUTO_TEST_CASE(Think_FailureWithoutUsageIsEstimated) {
  backend->status = CES_ERROR_INTERNAL;
  backend->billing = ThinkOutcome::kEstimate;
  CesThinkClient tc;
  open(tc);
  const int64_t before = balance();
  std::string reply;
  uint64_t charged = 0;
  const std::string prompt = "a prompt of thirty bytes......";
  BOOST_REQUIRE_EQUAL(prompt.size(), 30u);
  uint8_t rc = tc.think(prompt, nullptr, reply, charged);
  BOOST_CHECK_EQUAL(rc, CES_ERROR_INTERNAL);
  BOOST_CHECK_EQUAL(reply, "Hello, world.");
  const int64_t est =
      static_cast<int64_t>(thinkEstimate(fees(), prompt.size(), reply.size()));
  BOOST_CHECK(waitBalance(before - est));
}

// The estimate counts the reasoning text that the backend reports in
// outBytes, not only the reply text that reached the caller.
BOOST_AUTO_TEST_CASE(Think_EstimateCountsReasoning) {
  backend->status = CES_ERROR_INTERNAL;
  backend->billing = ThinkOutcome::kEstimate;
  backend->outBytes = 1500;   // 501 tokens: under the hold
  CesThinkClient tc;
  open(tc);
  const int64_t before = balance();
  std::string reply;
  uint64_t charged = 0;
  BOOST_CHECK_EQUAL(tc.think("hello", nullptr, reply, charged),
                    CES_ERROR_INTERNAL);
  const int64_t est =
      static_cast<int64_t>(thinkEstimate(fees(), 5, 1500));
  BOOST_CHECK(waitBalance(before - est));
}

// A backend that throws a value that is no std::exception ends the call
// with INTERNAL. The server keeps running.
BOOST_AUTO_TEST_CASE(Think_BackendThrowingAnythingIsInternal) {
  backend->throwOdd = true;
  CesThinkClient tc;
  open(tc);
  std::string reply;
  uint64_t charged = 0;
  BOOST_CHECK_EQUAL(tc.think("hello", nullptr, reply, charged),
                    CES_ERROR_INTERNAL);
  backend->throwOdd = false;
  CES_CHECK_OK(tc.think("again", nullptr, reply, charged));
}

// Bad prompts are refused before the backend runs, and the client still
// works after a refusal that closed the channel.
BOOST_AUTO_TEST_CASE(Think_BadInput) {
  CesThinkClient tc;
  open(tc);
  std::string reply;
  uint64_t charged = 0;
  BOOST_CHECK_EQUAL(tc.think("\xff\xfe", nullptr, reply, charged),
                    CES_ERROR_BAD_INPUT);
  BOOST_CHECK_EQUAL(tc.think(std::string(kMaxInput + 1, 'x'), nullptr, reply,
                             charged),
                    CES_ERROR_BAD_INPUT);
  BOOST_CHECK_EQUAL(tc.think("", nullptr, reply, charged), CES_ERROR_BAD_INPUT);
  BOOST_CHECK_EQUAL(backend->calls.load(), 0);
  CES_REQUIRE_OK(tc.think("fine", nullptr, reply, charged));
  BOOST_CHECK_EQUAL(backend->calls.load(), 1);
}

// stop() with a call in flight ends the call, returns the hold, and joins.
BOOST_AUTO_TEST_CASE(Think_StopWithCallInFlight) {
  backend->block = true;
  CesThinkClient tc;
  open(tc);
  const int64_t before = balance();
  uint8_t rc = CES_OK;
  std::thread caller([&] {
    std::string reply;
    uint64_t charged = 0;
    rc = tc.think("wait", nullptr, reply, charged);
  });
  BOOST_REQUIRE(waitUntil([&] { return backend->entered.load(); }));
  BOOST_CHECK_EQUAL(server->thinkHandler()->active(), 1u);
  server->thinkHandler()->stop();
  BOOST_CHECK_EQUAL(server->thinkHandler()->active(), 0u);
  caller.join();
  BOOST_CHECK_EQUAL(rc, CES_ERROR_INTERNAL);
  BOOST_CHECK(waitBalance(before));
}

// A call that the stop of the server cuts costs nothing, also when the model had
// started to answer.
BOOST_AUTO_TEST_CASE(Think_StopRefundsAStartedCall) {
  backend->block = true;
  backend->stopBilling = ThinkOutcome::kEstimate;
  CesThinkClient tc;
  open(tc);
  const int64_t before = balance();
  uint8_t rc = CES_OK;
  std::thread caller([&] {
    std::string reply;
    uint64_t charged = 0;
    rc = tc.think("wait", nullptr, reply, charged);
  });
  BOOST_REQUIRE(waitUntil([&] { return backend->entered.load(); }));
  server->thinkHandler()->stop();
  caller.join();
  BOOST_CHECK_EQUAL(rc, CES_ERROR_INTERNAL);
  BOOST_CHECK_EQUAL(balance(), before);
}

// A timed-out driveStreamVerb closes its channel immediately (HS_CLOSE) so
// the server stops metering/billing instead of waiting for idle GC.
BOOST_AUTO_TEST_CASE(Think_TimeoutClosesStream) {
  backend->pause = true;
  CesPlexClient plex;
  plex.setServerPubkey(server->_serverKeyPair().getPublicKeyAsHash());
  CES_REQUIRE_OK(plex.connect("localhost", rpcPort, "/ces/think/1", ownerKey));
  CesThinkClient tc;
  tc.attach(*plex.channel());
  std::string reply;
  uint64_t charged = 0;
  // The time is over when the first piece is there, and the others wait.
  const uint8_t rc = tc.think("slow", [&](std::string_view) {
    plex.channel()->setDeadline(std::chrono::steady_clock::now());
  }, reply, charged);
  BOOST_CHECK_EQUAL(rc, CES_ERROR_TIMEOUT);
  BOOST_CHECK_EQUAL(reply, "Hel");

  // Even while plex is still alive (not disconnected yet), the server saw
  // HS_CLOSE and removed the channel from the meter.
  BOOST_CHECK(waitUntil([&] {
    for (const auto& s : server->_channelMeter()->snapshot())
      if (s.tag.find("/ces/think/1") != std::string::npos) return false;
    return true;
  }, std::chrono::seconds(5)));

  backend->release = true;
  plex.disconnect();
}

// The backend gets the clean form of a chat request. The text streams, and
// the tool calls and the finish reason come back signed.
BOOST_AUTO_TEST_CASE(Chat_StreamsTheTextAndSignsTheToolCalls) {
  backend->chat.toolCalls = kToolCalls;
  backend->chat.finishReason = "tool_calls";
  CesThinkClient tc;
  open(tc);
  const int64_t before = balance();
  std::vector<std::string> got;
  std::string reply;
  ThinkChatEnd end;
  uint64_t charged = 0;
  CES_REQUIRE_OK(tc.chat(kChatRequest,
                         [&](std::string_view t) { got.emplace_back(t); },
                         reply, end, charged));
  BOOST_CHECK_EQUAL(reply, "Hello, world.");
  BOOST_CHECK_EQUAL(got.size(), 3u);
  BOOST_CHECK_EQUAL(end.toolCalls, kToolCalls);
  BOOST_CHECK_EQUAL(end.finishReason, "tool_calls");
  BOOST_CHECK_EQUAL(charged, thinkCost(fees(), backend->usage));
  BOOST_CHECK(waitBalance(before - static_cast<int64_t>(charged)));
  std::string clean;
  BOOST_REQUIRE(thinkChatCheck(kChatRequest, clean));
  std::lock_guard<std::mutex> lk(backend->mu);
  BOOST_CHECK(backend->lastChat);
  BOOST_CHECK_EQUAL(backend->lastPrompt, clean);
}

// CHAT with the report gets both, and THINK and CHAT share one channel.
BOOST_AUTO_TEST_CASE(Chat_ReportAndThinkOnOneChannel) {
  backend->chat.finishReason = "stop";
  backend->chat.reasoning = "r";
  CesThinkClient tc;
  open(tc);
  std::string reply;
  ThinkChatEnd end;
  uint64_t charged = 0;
  ThinkReport rep;
  CES_REQUIRE_OK(tc.chat(kChatRequest, nullptr, reply, end, charged, &rep));
  BOOST_CHECK(rep.usageKnown);
  BOOST_CHECK_EQUAL(rep.usage.promptTokens, 100u);
  BOOST_CHECK_EQUAL(rep.maxOutTokens, kMaxOut);
  BOOST_CHECK(end.toolCalls.empty());
  BOOST_CHECK_EQUAL(end.reasoning, "r");
  BOOST_CHECK_EQUAL(end.finishReason, "stop");
  CES_REQUIRE_OK(tc.think("plain", nullptr, reply, charged, {}, nullptr, &rep));
  BOOST_CHECK_EQUAL(reply, "Hello, world.");
  BOOST_CHECK_EQUAL(rep.maxOutTokens, kMaxOut);
  {
    std::lock_guard<std::mutex> lk(backend->mu);
    BOOST_CHECK(!backend->lastChat);
    BOOST_CHECK_EQUAL(backend->lastPrompt, "plain");
  }
  CES_REQUIRE_OK(tc.chat(kChatRequest, nullptr, reply, end, charged));
  BOOST_CHECK_EQUAL(end.reasoning, "r");
  BOOST_CHECK_EQUAL(backend->calls.load(), 3);
}

// The server refuses a bad chat request before the backend runs, and charges
// nothing. The channel stays open.
BOOST_AUTO_TEST_CASE(Chat_BadRequestIsFree) {
  CesThinkClient tc;
  open(tc);
  const int64_t before = balance();
  std::string reply;
  ThinkChatEnd end;
  uint64_t charged = 0;
  for (const std::string& bad :
       {std::string("hello"), std::string(R"({"messages":[]})"),
        std::string(R"({"messages":[{"role":"user","content":"hi"}],"model":"other"})"),
        std::string("{\"messages\":[{\"role\":\"user\",\"content\":\"\xff\"}]}"),
        std::string(kMaxInput + 1, ' '), std::string()})
    BOOST_CHECK_EQUAL(tc.chat(bad, nullptr, reply, end, charged), CES_ERROR_BAD_INPUT);
  BOOST_CHECK_EQUAL(backend->calls.load(), 0);
  BOOST_CHECK_EQUAL(balance(), before);
  CES_REQUIRE_OK(tc.chat(kChatRequest, nullptr, reply, end, charged));
}

// A chat input has no conversation file.
BOOST_AUTO_TEST_CASE(Chat_WithAFileIsRefused) {
  auto sink = std::make_shared<StatusSink>();
  auto done = sink->done.get_future();
  ThinkFile file;
  file.path = "/h/conversation";
  server->thinkHandler()->submit(ownerKey.getPublicKeyAsHash(),
                                 ThinkInput{kChatRequest, true}, sink, file);
  BOOST_REQUIRE(done.wait_for(std::chrono::seconds(10)) == std::future_status::ready);
  BOOST_CHECK_EQUAL(done.get(), CES_ERROR_BAD_INPUT);
  BOOST_CHECK_EQUAL(backend->calls.load(), 0);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(ThinkBrokeTests, ThinkBrokeFixture)

// A signer that cannot cover the hold is refused, and pays nothing.
BOOST_AUTO_TEST_CASE(Think_InsufficientBalance) {
  CesThinkClient tc;
  open(tc);
  std::string reply;
  uint64_t charged = 0;
  BOOST_CHECK_EQUAL(tc.think("hi", nullptr, reply, charged),
                    CES_ERROR_INSUFFICIENT_BALANCE);
  BOOST_CHECK_EQUAL(backend->calls.load(), 0);
  BOOST_CHECK_EQUAL(balance(), 1000);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(ThinkNoBackendTests, ThinkNoBackendFixture)

BOOST_AUTO_TEST_CASE(Think_NoBackendIsDisabled) {
  BOOST_CHECK(!server->thinkHandler()->enabled());
  CesThinkClient tc;
  open(tc);
  std::string reply;
  uint64_t charged = 0;
  BOOST_CHECK_EQUAL(tc.think("hi", nullptr, reply, charged),
                    CES_ERROR_DISABLED);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(ThinkFreeTests, ThinkFreeFixture)

// With no prices set THINK is off, so the operator never pays for free calls.
BOOST_AUTO_TEST_CASE(Think_ZeroFeesIsDisabled) {
  BOOST_CHECK(!server->thinkHandler()->enabled());
  CesThinkClient tc;
  open(tc);
  std::string reply;
  uint64_t charged = 0;
  BOOST_CHECK_EQUAL(tc.think("hi", nullptr, reply, charged),
                    CES_ERROR_DISABLED);
  BOOST_CHECK_EQUAL(backend->calls.load(), 0);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(ThinkShortIdleTests, ThinkShortIdleFixture)

// A gap between pieces that is longer than the channel idle time does not
// drop the channel: the server sends keepalive frames while the call runs.
BOOST_AUTO_TEST_CASE(Think_LongGapKeepsTheChannel) {
  backend->pause = true;
  CesThinkClient tc, quiet;
  open(tc);
  std::string reply;
  uint64_t charged = 0;
  std::vector<std::string> got;
  auto call = std::async(std::launch::async, [&] {
    return tc.think("hi", [&](std::string_view t) { got.emplace_back(t); },
                    reply, charged);
  });
  BOOST_REQUIRE(waitUntil([&] { return backend->entered.load(); }));
  // The server drops a quiet channel that came later, so the gap is long enough.
  open(quiet);
  const auto channels = [&] { return server->_channelMeter()->snapshot().size(); };
  BOOST_REQUIRE_EQUAL(channels(), 2u);
  BOOST_REQUIRE(waitUntil([&] { return channels() < 2; }));
  backend->release = true;
  CES_REQUIRE_OK(call.get());
  BOOST_CHECK_EQUAL(reply, "Hello, world.");
  BOOST_CHECK_EQUAL(got.size(), 3u);   // keepalives are not pieces
  BOOST_CHECK_EQUAL(charged, thinkCost(fees(), backend->usage));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(ThinkFeeQueryTests, ThinkFeeQueryFixture)

// A THINK pays fee_query, as every signed verb does, on top of its charge.
BOOST_AUTO_TEST_CASE(Think_PaysFeeQuery) {
  CesThinkClient tc;
  open(tc);
  const int64_t before = balance();
  std::string reply;
  uint64_t charged = 0;
  CES_REQUIRE_OK(tc.think("hi", nullptr, reply, charged));
  BOOST_CHECK(waitBalance(before - static_cast<int64_t>(charged) - 5));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(ThinkSmallBudgetTests, ThinkSmallBudgetFixture)

// The subsidy reservation is sized on the expected cost of the call, not on
// its worst case. A long prompt in a cool service gets the full discount
// when its expected cost fits the budget.
BOOST_AUTO_TEST_CASE(Think_LongPromptGetsTheFullDiscount) {
  CesThinkClient tc;
  open(tc);
  std::string reply;
  uint64_t charged = 0;
  CES_REQUIRE_OK(tc.think(std::string(3000, 'x'), nullptr, reply, charged));
  const uint64_t full = thinkCost(fees(), backend->usage);   // 70
  BOOST_CHECK_EQUAL(charged, full - full * 9999 / 10000);    // 1
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(ThinkOneSlotTests, ThinkOneSlotFixture)

// Past think_max_concurrent a call is refused with QUEUE_FULL, and the
// refused signer pays nothing for it.
BOOST_AUTO_TEST_CASE(Think_ConcurrencyCap) {
  backend->block = true;
  CesThinkClient first;
  open(first);
  uint8_t rc1 = CES_ERROR_INTERNAL;
  std::thread caller([&] {
    std::string reply;
    uint64_t charged = 0;
    rc1 = first.think("one", nullptr, reply, charged);
  });
  BOOST_REQUIRE(waitUntil([&] { return backend->entered.load(); }));

  CesThinkClient second;
  open(second);
  std::string reply;
  uint64_t charged = 0;
  BOOST_CHECK_EQUAL(second.think("two", nullptr, reply, charged),
                    CES_ERROR_QUEUE_FULL);
  BOOST_CHECK_EQUAL(backend->calls.load(), 1);

  backend->release = true;
  caller.join();
  BOOST_CHECK_EQUAL(rc1, CES_OK);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(ThinkSubsidyTests, ThinkSubsidyFixture)

// A cool service gives 99.99% off the hold and the charge, so an account
// with too little for the full hold can think. The subsidy it got stays in
// the heat; the unused reservation goes back.
BOOST_AUTO_TEST_CASE(Think_CoolServiceIsNearlyFree) {
  HeatSubsidy* sub = server->thinkHandler()->subsidy();
  BOOST_REQUIRE(sub->enabled());
  BOOST_REQUIRE_EQUAL(sub->multBp(), 1);   // at rest: 1 bp of the price
  CesThinkClient tc;
  open(tc);
  std::string reply;
  uint64_t charged = 0;
  CES_REQUIRE_OK(tc.think("hi there", nullptr, reply, charged));
  const uint64_t full = thinkCost(fees(), backend->usage);   // 70
  const uint64_t subsidized = full * 9999 / 10000;           // 69
  BOOST_CHECK_EQUAL(charged, full - subsidized);
  BOOST_CHECK(waitBalance(1000 - static_cast<int64_t>(charged)));
  // The heat holds what was given (less a little cooling since).
  BOOST_CHECK_LE(sub->heat(), subsidized);
  BOOST_CHECK_GE(sub->heat(), subsidized - 1);
}

BOOST_AUTO_TEST_SUITE_END()

#ifdef CES_THINK
// ===========================================================================
// ThinkHttpsBackend against a local plain-HTTP server (no network)
// ===========================================================================

namespace {

// Accepts connections on loopback, one after the other. For each one it reads
// one request, counts it, and sends a 200 event-stream reply as chunks, one
// per entry of `parts`.
struct FakeChatServer {
  boost::asio::io_context ioc;
  boost::asio::ip::tcp::acceptor acc{
      ioc, boost::asio::ip::tcp::endpoint(
               boost::asio::ip::address_v4::loopback(), 0)};
  std::vector<std::string> parts;
  std::function<void(size_t)> beforePart;   // runs before part i goes out
  bool cutEnd = false;   // close with no last chunk, as a broken connection
  std::atomic<int> requests{0};
  std::atomic<bool> stopping{false};
  std::mutex mu;
  std::string lastBody;   // the body of the last request
  std::thread th;

  void start() { th = std::thread([this] { serve(); }); }
  uint16_t port() const { return acc.local_endpoint().port(); }
  std::string url() const { return "http://127.0.0.1:" + std::to_string(port()); }
  ~FakeChatServer() {
    stopping = true;
    boost::system::error_code ec;
    boost::asio::ip::tcp::socket poke(ioc);
    poke.connect(acc.local_endpoint(), ec);   // ends the blocking accept
    if (th.joinable()) th.join();
  }

  void serve() {
    namespace asio = boost::asio;
    for (;;) {
      asio::ip::tcp::socket s(ioc);
      boost::system::error_code ec;
      acc.accept(s, ec);
      if (ec || stopping.load()) return;
      asio::streambuf in;
      size_t n = asio::read_until(s, in, "\r\n\r\n", ec);
      if (ec) continue;
      std::string head(asio::buffers_begin(in.data()),
                       asio::buffers_begin(in.data()) + n);
      in.consume(n);
      size_t len = 0;
      auto cl = head.find("Content-Length: ");
      if (cl != std::string::npos) len = std::stoul(head.substr(cl + 16));
      if (in.size() < len) asio::read(s, in, asio::transfer_exactly(len - in.size()), ec);
      {
        std::lock_guard<std::mutex> lk(mu);
        lastBody.assign(asio::buffers_begin(in.data()),
                        asio::buffers_begin(in.data()) + std::min(len, in.size()));
      }
      ++requests;
      std::string resp =
          "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
          "Transfer-Encoding: chunked\r\n\r\n";
      asio::write(s, asio::buffer(resp), ec);
      for (size_t i = 0; i < parts.size(); ++i) {
        const std::string& p = parts[i];
        if (beforePart) beforePart(i);
        char hex[16];
        std::snprintf(hex, sizeof(hex), "%zx\r\n", p.size());
        std::string chunk = hex + p + "\r\n";
        asio::write(s, asio::buffer(chunk), ec);
        if (ec) break;
      }
      if (!cutEnd) asio::write(s, asio::buffer(std::string("0\r\n\r\n")), ec);
      s.shutdown(asio::ip::tcp::socket::shutdown_both, ec);
    }
  }
};

// kSse split at its event ends, one chunk per event.
std::vector<std::string> sseEvents(const std::string& sse) {
  std::vector<std::string> out;
  size_t pos = 0;
  while (pos < sse.size()) {
    size_t e = sse.find("\n\n", pos);
    size_t end = e == std::string::npos ? sse.size() : e + 2;
    out.push_back(sse.substr(pos, end - pos));
    pos = end;
  }
  return out;
}

ThinkHttpsBackend makeBackend(const FakeChatServer& srv) {
  ThinkHttpsConfig c;
  c.baseUrl = srv.url();
  c.apiKey = "test-key";
  c.model = "m";
  c.timeout = std::chrono::seconds(20);
  return ThinkHttpsBackend(c);
}

}  // namespace

BOOST_AUTO_TEST_SUITE(ThinkHttpsTests)

// A whole stream: the text, the usage, OK.
BOOST_AUTO_TEST_CASE(Https_CompleteStream) {
  FakeChatServer srv;
  srv.parts = sseEvents(kSse);
  srv.start();
  auto b = makeBackend(srv);
  BOOST_REQUIRE(b.valid());
  std::atomic<bool> stop{false};
  std::string text;
  ThinkOutcome o = b.run({"hi"}, 10, stop, [&](std::string_view t) {
    text.append(t);
    return true;
  });
  CES_CHECK_OK(o.status);
  BOOST_CHECK_EQUAL(text, "Hi th\xc3\xa9re\n");
  BOOST_CHECK_EQUAL(o.billing, ThinkOutcome::kUsage);
  BOOST_CHECK_EQUAL(o.usage.promptTokens, 36u);
  BOOST_CHECK_EQUAL(srv.requests.load(), 1);
}

// A chat call sends the messages and the tools, and joins the tool calls.
BOOST_AUTO_TEST_CASE(Https_ChatSendsTheToolsAndJoinsTheCalls) {
  FakeChatServer srv;
  srv.parts = sseEvents(kToolSse);
  srv.start();
  auto b = makeBackend(srv);
  std::string clean;
  BOOST_REQUIRE(thinkChatCheck(kChatRequest, clean));
  std::atomic<bool> stop{false};
  std::string text;
  ThinkOutcome o = b.run({clean, true}, 10, stop, [&](std::string_view t) {
    text.append(t);
    return true;
  });
  CES_CHECK_OK(o.status);
  BOOST_CHECK_EQUAL(text, "Let me look.");
  BOOST_CHECK_EQUAL(o.chat.toolCalls, kToolCalls);
  BOOST_CHECK_EQUAL(o.chat.finishReason, "tool_calls");
  BOOST_CHECK_EQUAL(o.outBytes, 12u + 46u);   // the text and the tool calls
  std::lock_guard<std::mutex> lk(srv.mu);
  BOOST_CHECK_MESSAGE(srv.lastBody.find(
      R"("messages":[{"role":"system","content":"Be short."},{"role":"user","content":"hi"}],)"
      R"("tools":[{"type":"function","function":{"name":"shell"}}])") != std::string::npos,
      srv.lastBody);
}

// A stream that ends without "[DONE]" is not a complete reply.
BOOST_AUTO_TEST_CASE(Https_NoDoneIsNotSuccess) {
  FakeChatServer srv;
  auto ev = sseEvents(kSse);
  ev.pop_back();   // the [DONE] event
  srv.parts = ev;
  srv.start();
  auto b = makeBackend(srv);
  std::atomic<bool> stop{false};
  ThinkOutcome o = b.run({"hi"}, 10, stop,
                         [](std::string_view) { return true; });
  BOOST_CHECK_NE(o.status, CES_OK);
  BOOST_CHECK_EQUAL(o.billing, ThinkOutcome::kUsage);   // still billed by usage
}

// When the reader stops taking text (its client left), the backend still
// reads to the usage report, so the call is billed by usage.
BOOST_AUTO_TEST_CASE(Https_ClosedSinkStillReadsUsage) {
  std::atomic<int> n{0};
  FakeChatServer srv;
  srv.parts = sseEvents(kSse);
  // The usage report goes out after the reader stopped.
  srv.beforePart = [&](size_t i) {
    if (i + 2 == srv.parts.size()) waitUntil([&] { return n.load() > 0; });
  };
  srv.start();
  auto b = makeBackend(srv);
  std::atomic<bool> stop{false};
  ThinkOutcome o = b.run({"hi"}, 10, stop, [&](std::string_view) {
    ++n;
    return false;
  });
  BOOST_CHECK_EQUAL(n.load(), 1);
  BOOST_CHECK_NE(o.status, CES_OK);
  BOOST_CHECK_EQUAL(o.billing, ThinkOutcome::kUsage);
  BOOST_CHECK_EQUAL(o.usage.promptTokens, 36u);
}

// A stop that is set before the call sends no request.
BOOST_AUTO_TEST_CASE(Https_StopBeforeStartSendsNothing) {
  FakeChatServer srv;
  srv.parts = sseEvents(kSse);
  srv.start();
  auto b = makeBackend(srv);
  std::atomic<bool> stop{true};
  ThinkOutcome o = b.run({"hi"}, 10, stop,
                         [](std::string_view) { return true; });
  BOOST_CHECK_NE(o.status, CES_OK);
  BOOST_CHECK_EQUAL(o.billing, ThinkOutcome::kNone);
  // The server takes one connection after the other, so the request of a second
  // call comes after all that the first one sent.
  stop = false;
  CES_CHECK_OK(b.run({"hi"}, 10, stop, [](std::string_view) { return true; }).status);
  BOOST_CHECK_EQUAL(srv.requests.load(), 1);
}

// A stop while the call waits for the rest of the reply ends it soon. The server
// sends the rest only after the call, or after 10 s.
BOOST_AUTO_TEST_CASE(Https_StopWhileStreaming) {
  std::atomic<bool> stop{false}, got{false}, ended{false};
  FakeChatServer srv;
  srv.parts = sseEvents(kSse);
  srv.beforePart = [&](size_t i) {
    if (i + 2 != srv.parts.size()) return;
    waitUntil([&] { return got.load(); });
    stop = true;
    waitUntil([&] { return ended.load(); }, std::chrono::seconds(10));
  };
  srv.start();
  auto b = makeBackend(srv);
  const auto t0 = std::chrono::steady_clock::now();
  ThinkOutcome o = b.run({"hi"}, 10, stop, [&](std::string_view) {
    got = true;
    return true;
  });
  const auto took = std::chrono::steady_clock::now() - t0;
  ended = true;
  BOOST_CHECK_NE(o.status, CES_OK);
  BOOST_CHECK(took < std::chrono::seconds(5));
}

// A piece of the reply reaches the reader when it comes. The server holds its
// last event until the reader has the text of an earlier one.
BOOST_AUTO_TEST_CASE(Https_APieceDoesNotWaitForTheNextOnes) {
  FakeChatServer srv;
  srv.parts = sseEvents(kSse);
  std::atomic<bool> got{false}, early{false};
  srv.beforePart = [&](size_t i) {
    if (i + 1 == srv.parts.size())
      early = waitUntil([&] { return got.load(); }, std::chrono::seconds(5));
  };
  srv.start();
  auto b = makeBackend(srv);
  std::atomic<bool> stop{false};
  ThinkOutcome o = b.run({"hi"}, 10, stop, [&](std::string_view) {
    got = true;
    return true;
  });
  CES_CHECK_OK(o.status);
  BOOST_CHECK(early.load());
}

// A stream that breaks before its usage report is billed by the bytes that
// came, the reasoning too.
BOOST_AUTO_TEST_CASE(Https_ABrokenStreamCountsItsReasoning) {
  FakeChatServer srv;
  srv.parts = sseEvents(kSse);
  srv.parts.resize(4);   // the role, a keep-alive, "We need" (reasoning), "Hi"
  srv.cutEnd = true;
  srv.start();
  auto b = makeBackend(srv);
  std::atomic<bool> stop{false};
  std::string text;
  ThinkOutcome o = b.run({"hi"}, 10, stop, [&](std::string_view t) {
    text.append(t);
    return true;
  });
  BOOST_CHECK_NE(o.status, CES_OK);
  BOOST_CHECK_EQUAL(o.billing, ThinkOutcome::kEstimate);
  BOOST_CHECK_EQUAL(text, "Hi");
  BOOST_CHECK_EQUAL(o.outBytes, 9u);   // 7 bytes of reasoning and 2 of text
}

// An API with a queue answers 200 at once and sends comments until the model
// starts. A call that ends before the first chunk is no work.
BOOST_AUTO_TEST_CASE(Https_AQueueIsNoWork) {
  // With `hold`, the API sends its first part, and the others after the call.
  auto run = [](std::vector<std::string> parts, bool hold,
                std::chrono::milliseconds timeout) {
    std::atomic<bool> ended{false};
    FakeChatServer srv;
    srv.parts = std::move(parts);
    if (hold) {
      srv.beforePart = [&](size_t i) {
        if (i > 0) waitUntil([&] { return ended.load(); });
      };
    }
    srv.start();
    ThinkHttpsConfig c;
    c.baseUrl = srv.url();
    c.model = "m";
    c.timeout = timeout;
    ThinkHttpsBackend b(c);
    std::atomic<bool> stop{false};
    ThinkOutcome o = b.run({"hi"}, 10, stop, [](std::string_view) { return true; });
    ended = true;
    return o;
  };
  const std::string wait = ": keep-alive\n\n";

  // The API closes the stream, or the time is over, while the call waits.
  ThinkOutcome o = run({wait, wait}, false, std::chrono::seconds(20));
  BOOST_CHECK_NE(o.status, CES_OK);
  BOOST_CHECK_EQUAL(o.billing, ThinkOutcome::kNone);
  o = run({wait, wait}, true, std::chrono::milliseconds(100));
  BOOST_CHECK_EQUAL(o.status, CES_ERROR_TIMEOUT);
  BOOST_CHECK_EQUAL(o.billing, ThinkOutcome::kNone);

  // The first chunk of a reply is work.
  o = run({wait, sseEvents(kSse)[0]}, false, std::chrono::seconds(20));
  BOOST_CHECK_NE(o.status, CES_OK);
  BOOST_CHECK_EQUAL(o.billing, ThinkOutcome::kEstimate);
}

// A stop ends a call that waits in a connect, also when the host has a second
// address to try.
BOOST_AUTO_TEST_CASE(Https_StopEndsAConnectWithTwoAddresses) {
  using boost::asio::ip::tcp;
  boost::asio::io_context io;
  tcp::resolver res(io);
  boost::system::error_code ec;
  const auto found = res.resolve("localhost", "80", ec);
  if (ec || found.size() < 2) {
    BOOST_TEST_MESSAGE("localhost has one address here; nothing to check");
    return;
  }
  // Two listeners on one port, each with a full queue: a connect waits.
  tcp::acceptor a4(io), a6(io);
  tcp::socket f4(io), f6(io);
  bool ready = false;
  for (int i = 0; i < 20 && !ready; ++i) {
    a4 = tcp::acceptor(io, tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0), false);
    a6 = tcp::acceptor(io);
    a6.open(tcp::v6());
    a6.set_option(boost::asio::ip::v6_only(true));
    a6.bind({boost::asio::ip::address_v6::loopback(), a4.local_endpoint().port()}, ec);
    ready = !ec;
  }
  BOOST_REQUIRE(ready);
  a4.listen(0);
  a6.listen(0);
  f4.connect(a4.local_endpoint());
  f6.connect(a6.local_endpoint());

  ThinkHttpsConfig c;
  c.baseUrl = "http://localhost:" + std::to_string(a4.local_endpoint().port());
  c.model = "m";
  c.timeout = std::chrono::seconds(15);
  ThinkHttpsBackend b(c);
  std::atomic<bool> stop{false};
  // A connection to that port that waits for its answer, in the table of Linux.
  char synSent[16];
  std::snprintf(synSent, sizeof(synSent), ":%04X 02 ",
                static_cast<unsigned>(a4.local_endpoint().port()));
  const auto connecting = [&] {
    for (const char* table : {"/proc/net/tcp", "/proc/net/tcp6"}) {
      std::ifstream f(table);
      for (std::string l; std::getline(f, l);)
        if (l.find(synSent) != std::string::npos) return true;
    }
    return false;
  };
  std::thread stopper([&] {
    waitUntil(connecting, std::chrono::seconds(5));
    stop = true;
  });
  const auto t0 = std::chrono::steady_clock::now();
  ThinkOutcome o = b.run({"hi"}, 10, stop, [](std::string_view) { return true; });
  stopper.join();
  BOOST_CHECK_NE(o.status, CES_OK);
  BOOST_CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5));
}

BOOST_AUTO_TEST_SUITE_END()
#endif  // CES_THINK
