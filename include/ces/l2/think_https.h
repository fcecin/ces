// think_https.h - OpenAI-format HTTP/HTTPS chat-completions backend: one
// POST <base>/chat/completions per call, streamed (SSE), over HTTPS with
// certificate and host name checks (plain http:// is accepted for a local
// model server). Built when CES_THINK or CES_AGENT is enabled (needs OpenSSL).
//
// Shared by builtin:think and the in-process content-moderation agent; each
// instantiates its own independent backend with its own config.
//
// The model's context window comes from GET <base>/models, asked once (see
// contextWindow).
//
// Each call runs on the caller's thread with its own io_context. The
// configured timeout bounds the whole call. `stop` ends it within ~100 ms.

#pragma once

#if defined(CES_THINK) || defined(CES_THINK_HTTPS)

#include <ces/l2/think_backend.h>

#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>

namespace ces {

struct ThinkHttpsConfig {
  std::string baseUrl;          // e.g. "https://api.deepseek.com"
  std::string apiKey;           // sent as "Authorization: Bearer <key>"
  std::string model;
  bool reasoning = false;
  std::string reasoningEffort;  // optional OpenAI/Gemini reasoning_effort
  std::chrono::milliseconds timeout{300'000};
};

class ThinkHttpsBackend : public ThinkBackend {
 public:
  explicit ThinkHttpsBackend(ThinkHttpsConfig cfg);
  ~ThinkHttpsBackend() override;
  // False when the base URL does not parse or TLS setup failed.
  bool valid() const { return valid_; }
  ThinkOutcome run(const ThinkInput& input, uint32_t maxOut,
                   const std::atomic<bool>& stop,
                   const std::function<bool(std::string_view)>& onText)
      override;
  // Asks GET <base>/models on the first use and keeps the answer (an API
  // that lists the model with no window gives 0 for good). When the API
  // does not answer, it asks again after 10 minutes. A call waits at most
  // 5 s for it.
  uint32_t contextWindow() override;

  struct Impl;

 private:
  ThinkHttpsConfig cfg_;
  bool valid_ = false;
  std::unique_ptr<Impl> impl_;
  std::mutex windowMu_;
  bool windowKnown_ = false;
  uint32_t window_ = 0;
  std::chrono::steady_clock::time_point windowAskedAt_{};
};

// Shared factory used by both builtin:think and the content-moderation agent.
// Returns nullptr when `baseUrl` is empty, when a non-loopback URL has no
// `apiKeyFile` (loopback plain http:// works without a key file), when
// `apiKeyFile` is unreadable/empty, or when URL/TLS setup fails.
std::shared_ptr<ThinkHttpsBackend> makeThinkHttpsBackend(
    const std::string& baseUrl, const std::string& model,
    const std::string& apiKeyFile, bool reasoning,
    const std::string& reasoningEffort, uint32_t timeoutSecs,
    const char* logTag);

}  // namespace ces

#endif  // CES_THINK || CES_THINK_HTTPS
