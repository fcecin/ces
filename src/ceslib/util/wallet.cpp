#include <ces/util/wallet.h>

#include <ces/l2/think_backend.h>  // thinkValidUtf8
#include <ces/util/hex.h>
#include <ces/util/resolver.h>
#include <ces/util/fileperm.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <iomanip>
#include <optional>

#include <minx/blog.h>

LOG_MODULE("ceslib");

namespace ces {

static constexpr int MINE_UNKNOWN_RESPONSE_RETRIES = 3;


// =============================================================================
// Wallet — key loading
// =============================================================================

KeyPair Wallet::loadKey(const std::string& hex) {
  if (hex.length() == 66) {
    uint8_t type =
      static_cast<uint8_t>(strtol(hex.substr(0, 2).c_str(), nullptr, 16));
    minx::Hash rawPriv;
    minx::stringToHash(rawPriv, hex.substr(2));
    if (type == 0x01)
      return KeyPair(rawPriv, KeyAlgo::SECP256K1);
    return KeyPair(rawPriv, KeyAlgo::ED25519);
  }
  minx::Hash rawPriv;
  minx::stringToHash(rawPriv, hex);
  return KeyPair(rawPriv, KeyAlgo::ED25519);
}

std::string Wallet::algoPrefix(KeyAlgo algo) {
  return (algo == KeyAlgo::SECP256K1) ? "01" : "00";
}

const char* Wallet::algoLabel(const KeyPair& kp) {
  return (kp.getAlgorithm() == KeyAlgo::SECP256K1) ? "[SECP]" : "[ED  ]";
}

// =============================================================================
// Wallet — file I/O
// =============================================================================

void Wallet::loadFromFile(const fs::path& path) {
  std::ifstream f(path);
  if (!f.is_open())
    throw std::runtime_error("Cannot open wallet file: " + path.string());
  std::string line;
  while (std::getline(f, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line.empty()) continue;
    // Format: KEY [LABEL]  — label is everything after the first space
    auto sp = line.find(' ');
    if (sp != std::string::npos)
      addKeyUnique(line.substr(0, sp), line.substr(sp + 1));
    else
      addKeyUnique(line);
  }
}

void Wallet::loadFromString(const std::string& colonSeparated) {
  std::stringstream ss(colonSeparated);
  std::string s;
  while (std::getline(ss, s, ':'))
    if (!s.empty())
      addKeyUnique(s);  // no labels in colon-separated format
}

void Wallet::saveToFile(const fs::path& path) const {
  // A bare file name ("keys.txt") has no parent: it goes in the current
  // directory, which is there already.
  if (path.has_parent_path())
    fs::create_directories(path.parent_path());
  std::string text;
  for (size_t i = 0; i < keys_.size(); ++i) {
    text += keys_[i];
    if (i < labels_.size() && !labels_[i].empty())
      text += " " + labels_[i];
    text += "\n";
  }
  // Create the file if there is none, and tighten its permissions to
  // owner-only BEFORE writing any key bytes, so the private keys never sit in
  // a world-readable file.
  {
    std::ofstream create(path, std::ios::app);
    if (!create.is_open())
      throw std::runtime_error("Cannot write wallet file: " + path.string());
  }
  auto permErr = setSecurePermission(path);
  if (!permErr.empty())
    throw std::runtime_error("Failed to set wallet file permissions: " + permErr);

  // Write over the old bytes and cut the file last, so that a write that
  // fails leaves the old keys in the file.
  {
    std::fstream f(path, std::ios::in | std::ios::out | std::ios::binary);
    if (!f.is_open())
      throw std::runtime_error("Cannot write wallet file: " + path.string());
    f << text;
    f.close();
    if (!f)
      throw std::runtime_error("Cannot write wallet file: " + path.string());
  }
  fs::resize_file(path, text.size());
}

// =============================================================================
// Wallet — key management
// =============================================================================

int Wallet::generate(int count, KeyAlgo algo, const std::string& label) {
  if (count < 1)
    count = 1;
  int firstNew = size();
  std::string prefix = algoPrefix(algo);
  for (int i = 0; i < count; ++i) {
    KeyPair k(algo);
    addKeyUnique(prefix + k.getPrivateKeyHexStr(), label);
  }
  return firstNew;
}

// The form that the wallet writes. One key has more texts: capital letters, or raw with no "00" in
// a file of another program.
static std::string writtenForm(std::string key) {
  std::transform(key.begin(), key.end(), key.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  const bool secp = key.length() == 66 && key.compare(0, 2, "01") == 0;
  return (secp ? "01" : "00") + key.substr(key.length() - 64);
}

bool Wallet::addKey(const std::string& hex, KeyAlgo defaultAlgo,
                    const std::string& label) {
  std::string key;
  // The first two of 66 characters name the algorithm, or they are the "0x" of
  // another program. Such a key is as raw as one with 64 characters.
  const std::string front = hex.length() == 66 ? hex.substr(0, 2) : "";
  if (front == "00" || front == "01") {
    key = hex;
  } else if (front == "0x" || front == "0X") {
    key = algoPrefix(defaultAlgo) + hex.substr(2);
  } else if (hex.length() == 64) {
    key = algoPrefix(defaultAlgo) + hex;
  } else {
    throw std::runtime_error(
      "Key must be 64 hex chars (raw), or 66 hex chars that start with 00 "
      "(ed25519) or 01 (secp256k1)");
  }
  for (const auto& k : keys_)
    if (writtenForm(k) == writtenForm(key))
      return false;
  addKeyUnique(key, label);
  return true;
}

void Wallet::removeKey(int index) {
  (void)keys_.at(index);  // a bad index throws, as in keyHex
  keys_.erase(keys_.begin() + index);
  labels_.erase(labels_.begin() + index);
}

// =============================================================================
// Wallet — key resolution
// =============================================================================

static constexpr const char* kNoKeys = "No keys in wallet. Use 'keys gen -w' first";

std::string Wallet::resolveKey(const std::string& input) const {
  if (input.empty())
    return "";
  if (input[0] == '@') {
    if (input.size() == 1)
      throw std::runtime_error("Invalid wallet index: @");
    if (keys_.empty())
      throw std::runtime_error(kNoKeys);
    try {
      int index = std::stoi(input.substr(1));
      if (index < 0 || index >= size())
        throw std::runtime_error("Index bounds");
      return loadKey(keys_[index]).getPublicKeyHexStr();
    } catch (...) {
      throw std::runtime_error("Invalid wallet index: " + input);
    }
  }
  return input;
}

KeyPair Wallet::resolveActor(const std::string& actorArg) const {
  if (!actorArg.empty()) {
    std::string target = resolveKey(actorArg);
    // Hex can come in capital letters. getPublicKeyHexStr() has small ones.
    std::transform(target.begin(), target.end(), target.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    for (auto& k : keys_) {
      KeyPair kp = loadKey(k);
      if (kp.getPublicKeyHexStr() == target)
        return kp;
    }
    throw std::runtime_error("Actor key not found in wallet");
  }
  if (!keys_.empty())
    return loadKey(keys_[0]);
  throw std::runtime_error(kNoKeys);
}

// The file has one key on each line, with its label behind it.
static std::string oneLine(std::string label) {
  std::replace(label.begin(), label.end(), '\n', ' ');
  std::replace(label.begin(), label.end(), '\r', ' ');
  return label;
}

void Wallet::setLabel(int index, const std::string& label) {
  labels_.at(index) = oneLine(label);
}

int Wallet::findByLabel(const std::string& label) const {
  for (size_t i = 0; i < labels_.size(); ++i)
    if (labels_[i] == label)
      return static_cast<int>(i);
  return -1;
}

void Wallet::addKeyUnique(const std::string& key, const std::string& label) {
  // Validate at insertion so callers get a clean error at load time,
  // not a terminate() from deep inside loadKey() during the first sign.
  try {
    (void)loadKey(key);
  } catch (const std::exception&) {
    // The text is a private key with a small mistake. The error goes to logs and
    // to `cesh chat`, so it says which key it is, and never shows it.
    throw std::runtime_error("invalid wallet key at @" + std::to_string(keys_.size()) + ": it has " +
                             std::to_string(key.size()) +
                             " characters, and a key is 64 or 66 hex characters");
  }
  if (std::find(keys_.begin(), keys_.end(), key) == keys_.end()) {
    keys_.push_back(key);
    labels_.push_back(oneLine(label));
  }
}

// =============================================================================
// Parsing helpers
// =============================================================================

bool is32ByteHex(const std::string& s) {
  if (s.length() != 64)
    return false;
  for (char c : s) {
    if (!std::isxdigit(static_cast<unsigned char>(c)))
      return false;
  }
  return true;
}

namespace {

// If `input` is exactly 64 hex chars, decode as a 32-byte hash.
std::optional<Hash> tryParseHashHex(const std::string& input) {
  if (!is32ByteHex(input)) return std::nullopt;
  Hash h{};
  auto bytes = parseHex(input);
  std::copy(bytes.begin(), bytes.end(), h.begin());
  return h;
}

// "Smart string" parser shared by asset-key (N=32) and asset-content
// (N=210): if input parses as a 32-byte hex hash, the output holds
// those 32 bytes followed by zeros; otherwise input is treated as
// raw bytes (capped at N) followed by zeros.
template <size_t N>
std::array<uint8_t, N> parseHashOrText(const std::string& input) {
  static_assert(N >= 32, "parseHashOrText assumes N can hold a hash");
  std::array<uint8_t, N> data{};
  if (input.empty()) return data;
  if (auto h = tryParseHashHex(input)) {
    std::copy(h->begin(), h->end(), data.begin());
    return data;
  }
  if (input.size() > N)
    throw std::runtime_error("Input string exceeds limit (" +
                             std::to_string(N) + " bytes)");
  std::copy(input.begin(), input.end(), data.begin());
  return data;
}

} // namespace

Hash parseAssetKey(const std::string& input) {
  return parseHashOrText<32>(input);
}

AssetData parseAssetContent(const std::string& input) {
  return parseHashOrText<210>(input);
}

AssetData parseHexContent(const std::string& hexStr) {
  auto bytes = parseHex(hexStr);
  if (bytes.size() > 210)
    throw std::runtime_error("Hex content exceeds 210 bytes (420 hex chars)");
  AssetData data;
  data.fill(0);
  std::copy(bytes.begin(), bytes.end(), data.begin());
  return data;
}

// True when `s` is UTF-8 with no control character (C0, DEL, C1), so a terminal
// can show it.
static bool isPrintableUtf8(std::string_view s) {
  if (!thinkValidUtf8(s))
    return false;
  for (size_t i = 0; i < s.size(); ++i) {
    const auto c = static_cast<unsigned char>(s[i]);
    if (c < 0x20 || c == 0x7F)
      return false;
    // C1 is C2 80 to C2 9F. In valid UTF-8 another byte follows each C2.
    if (c == 0xC2 && static_cast<unsigned char>(s[i + 1]) < 0xA0)
      return false;
  }
  return true;
}

std::string contentToDisplayString(const AssetData& data) {
  // Zeros fill the content after a text. All other content is hex (210 bytes =
  // 420 chars) with nothing cut, so binary content round-trips.
  size_t len = data.size();
  while (len > 0 && data[len - 1] == 0)
    --len;
  const std::string text(reinterpret_cast<const char*>(data.data()), len);
  if (len > 0 && isPrintableUtf8(text))
    return text;

  std::stringstream ss;
  ss << std::hex << std::setfill('0');
  for (size_t i = 0; i < data.size(); ++i)
    ss << std::setw(2) << static_cast<int>(data[i]);
  return ss.str();
}

// =============================================================================
// ClientSession
// =============================================================================

namespace {

// "Connect failed: no reply from <where> (<how>, N tries)". Names the
// address, so a caller that used the default server sees which one.
template <class Endpoint>
std::string connectFailed(const Endpoint& ep, const char* how, int tries) {
  return "Connect failed: no reply from " + ep.address().to_string() + ":" +
         std::to_string(ep.port()) + " (" + how + ", " +
         std::to_string(tries) + (tries == 1 ? " try)" : " tries)");
}

// Open the client's own socket. A failure here is not a silent server.
void startOrThrow(CesClient& client, uint16_t port) {
  if (!client.start(port))
    throw std::runtime_error(
      port ? "Cannot open the local UDP port " + std::to_string(port) + ": is it in use?"
           : std::string("Cannot open a local UDP socket"));
}
void startProxyOrThrow(CesClient& client, const boost::asio::ip::tcp::endpoint& ep) {
  if (!client.start(0))
    throw std::runtime_error("Connect failed: no TCP proxy at " + ep.address().to_string() +
                             ":" + std::to_string(ep.port()));
}

}  // namespace

ClientSession::ClientSession(bool cacheOnly, uint16_t port,
                             const boost::asio::ip::udp::endpoint& ep,
                             const KeyPair* kp, int tries, int replyMs)
    : isTcp(false) {
  client_.emplace(ep, !cacheOnly);
  startOrThrow(*client_, port);
  client_->setTries(tries);
  if (replyMs > 0)
    client_->setRetryIntervalMs(replyMs);
  if (kp)
    client_->setKey(*kp);
  if (!client_->connect())
    throw std::runtime_error(connectFailed(ep, "UDP", tries));
}

ClientSession::ClientSession(bool cacheOnly,
                             const boost::asio::ip::tcp::endpoint& proxyEp,
                             const KeyPair* kp, int tries, int replyMs)
    : isTcp(true) {
  client_.emplace(proxyEp, !cacheOnly);
  startProxyOrThrow(*client_, proxyEp);
  client_->setTries(tries);
  if (replyMs > 0)
    client_->setRetryIntervalMs(replyMs);
  if (kp)
    client_->setKey(*kp);
  if (!client_->connect())
    throw std::runtime_error(connectFailed(proxyEp, "TCP proxy", tries));
}

ClientSession::ClientSession(bool cacheOnly, const std::string& serverStr,
                             const KeyPair* kp, int tries) {
  // CesClient is non-movable, so we hold it inside an std::optional and
  // emplace it AFTER probing — no default-construct-then-replace dance.
  auto probe = Resolver::probe(serverStr);
  isTcp = probe.isTcp;
  if (probe.isTcp)
    client_.emplace(probe.tcpEp, !cacheOnly);
  else
    client_.emplace(probe.udpEp, !cacheOnly);

  if (probe.isTcp) startProxyOrThrow(*client_, probe.tcpEp);
  else startOrThrow(*client_, 0);
  client_->setTries(tries);
  if (kp)
    client_->setKey(*kp);
  if (!client_->connect()) {
    if (probe.isTcp) throw std::runtime_error(connectFailed(probe.tcpEp, "TCP", tries));
    throw std::runtime_error(connectFailed(probe.udpEp, "UDP", tries));
  }
}

ClientSession::~ClientSession() {
  if (client_) {
    client_->disconnect();
    client_->stop();
  }
}

// =============================================================================
// Mining helper
// =============================================================================

MineResult mineOnce(CesClient& client, int extraDifficulty,
                    const std::map<std::string, std::string>& appData,
                    int numThreads,
                    std::function<void(int)> statusCallback,
                    std::function<void(uint64_t)> progressCallback,
                    uint64_t chunkIters, bool untrusted) {
  std::optional<minx::MinxProveWork> w;
  if (progressCallback && chunkIters > 0) {
    // Bounded-window search so a long solve reports live progress. mine()
    // returns nullopt when a window is exhausted (continue, next window) OR on a
    // failure. A server that is gone is a failure after some seconds, so ask for
    // the ticket first. Any other failure returns ~instantly without hashing;
    // distinguish by the call's wall time and bail after a few instant failures.
    // MinxProveWork is move-constructible but not move-assignable (const member),
    // so populate the optional with emplace (construction), never assignment.
    uint64_t nonce = 0;
    int instantFails = 0;
    const uint8_t firstDifficulty = client.getMinDifficulty();
    while (ces::notInterrupted()) {
      if (!client.ensureServerTicket()) {
        if (ces::interrupted()) break;
        return {false, 0, -1};
      }
      // Each INFO can bring a higher one, and then the search has no end.
      if (untrusted && client.getMinDifficulty() > firstDifficulty)
        return {false, 0, -1};
      auto t0 = std::chrono::steady_clock::now();
      auto found = client.mine(extraDifficulty, appData, numThreads, nonce,
                               chunkIters);
      if (found) { w.emplace(std::move(*found)); break; }
      double secs = std::chrono::duration<double>(
          std::chrono::steady_clock::now() - t0).count();
      if (secs < 0.02) {
        if (++instantFails >= 5) return {false, 0, -1};
      } else {
        instantFails = 0;
        nonce += chunkIters;
        progressCallback(nonce);
      }
    }
    if (!w) return {false, 0, 0};
  } else {
    auto found = client.mine(extraDifficulty, appData, numThreads);
    if (!found)
      return {false, 0, -1};
    w.emplace(std::move(*found));
  }

  const int found = minx::getDifficulty(w->solution);
  int attempts = 0;
  while (ces::notInterrupted()) {
    minx::Hash b;
    uint64_t credit, t;
    int r = client.proveWork(*w, b, credit, t);

    if (statusCallback)
      statusCallback(r);

    if (r == minx::MINX_SOLUTION_SPENT)
      return {true, credit, r, found};

    if (r == minx::MINX_SOLUTION_UNTIMELY)
      return {false, 0, r, found};

    // The server drops a solution that is below its difficulty and says nothing, so
    // its state stays "unspent". The operator can raise the difficulty, or turn the
    // engine off, while a search runs. The INFO before the question has both.
    if (r == minx::MINX_SOLUTION_UNSPENT &&
        (client.getServerPowEngine() == 0 || found < client.getMinDifficulty()))
      return {false, 0, minx::MINX_SOLUTION_UNKNOWN, found};

    if (r == minx::MINX_SOLUTION_UNKNOWN || untrusted) {
      if (++attempts > MINE_UNKNOWN_RESPONSE_RETRIES)
        return {false, 0, r, found};
    }

    ces::sleep(client.getRetryIntervalMs());
  }

  return {false, 0, 0, found};
}

} // namespace ces
