// compute_client.h - blocking client for the L2 compute protocol.
//
// Same shape as CesFileClient: one instance, one RUDP channel, one
// server. Each verb method is blocking. Response signatures are
// verified if setServerPubkey() has been called; unverified responses
// log one LOGERROR and return the bytes.
//
// Verbs:
//   launch(signer, name)    → pid + started_at_us  (always mints
//                             a new id; multiple instances per source
//                             coexist up to compute_max_instances)
//   kill(signer, id)        → ok
//   list(signer)            → owner-scoped [pid, name,
//                             started_at_us, file_balance, cpu, rss,
//                             ports]*
//   stat(id)                → started_at_us, file_balance, cpu, rss,
//                             ports, name  (public — any signer)
//   instances(path)         → public [pid, started_at_us, cpu,
//                             rss, ports]* for `path` (no owner check;
//                             enables discovery AND dialing of services)
//
// LAUNCH / KILL are owner-gated (they mutate); LIST is scoped to the
// signer's own instances. STAT and INSTANCES are public to any signer —
// they expose a live instance's leased ports so anyone can discover a
// running service and dial it. No unsigned verbs in the compute protocol
// (every verb rides a signed bind and pays feeQuery).

#pragma once

#include <ces/buffer.h>
#include <ces/keys.h>
#include <ces/types.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace ces {

class CesPlexChannel;

class CesComputeClient {
public:
  struct InstanceInfo {
    uint64_t pid = 0;
    std::string sourceName;
    uint64_t startedAtUs = 0;
    uint64_t fileBalance = 0;
    // Last supervisor-tick sample. cpuBasisPoints is in units of
    // one core: 10000 = 100% of a single CPU (Lua children are
    // single-threaded so 10000 is the practical ceiling).
    uint32_t cpuBasisPoints = 0;
    uint64_t rssBytes = 0;
    // The instance's statically-leased UDP ports (0 = no lease):
    // clientPort = outbound CES-client source port; rpcPort = the
    // instance's own inbound /ces/luarpc/1 host port (directly dialable).
    uint16_t clientPort = 0;
    uint16_t rpcPort = 0;
    // The instance's program-keypair pubkey (0 = none). A peer needs it to
    // address this instance's /ces/luarpc/1 endpoint via ces.conn.connect.
    std::array<uint8_t, 32> programPubkey{};
  };

  struct ServiceResolveInfo {
    bool exists = false;
    uint8_t state = 0;       // 0=offline, 1=hibernated, 2=online
    bool isService = false;
    std::string path;
    std::string codePath;
    std::array<uint8_t, 32> codeSha256{};  // the pin on disk, zero = none
    // The code that runs. Zero when nothing runs, or when the server is older
    // than this field.
    std::array<uint8_t, 32> runningCodeSha256{};
    std::array<uint8_t, 32> ownerPubkey{};
    std::array<uint8_t, 32> programPubkey{};
    uint64_t pid = 0;
    uint16_t rpcPort = 0;
    uint16_t plexPort = 0;
    bool acceptsConn = false;
    uint64_t startedAtUs = 0;
    uint8_t wakePolicy = 0;  // 0=manual, 1=wake_on_call
    uint32_t idleSleepS = 0;
    uint8_t tier = 0;        // 0=micro, 1=dedicated. Online: the tier that runs
    uint64_t memMax = 0;
    std::string manifestName;
    std::string manifestVersion;
    std::string manifestDesc;
    std::string redirect;
    bool canWake = false;
    bool lowBalance = false;
  };

  struct ServiceCreateParams {
    std::string path;
    std::string codePath;
    std::array<uint8_t, 32> codeSha256{};
    bool pinCode = false;
    bool unpinCode = false;
    bool autoStart = false;
    uint64_t initialDeposit = 0;
    uint8_t wakePolicy = 1;  // wake_on_call
    uint32_t idleSleepS = 600;
    uint8_t tier = 0;
    uint64_t memMax = 0;
  };

  struct ServiceCreateResult {
    std::array<uint8_t, 32> programPubkey{};
    std::array<uint8_t, 32> codeSha256{};
    uint64_t balance = 0;
    uint64_t costDebited = 0;
    uint64_t pid = 0;
    uint64_t startedAtUs = 0;
  };

  struct ServiceUpdateParams {
    std::string target;
    bool updateCode = false;
    std::string codePath;
    bool updateCodeSha256 = false;
    std::array<uint8_t, 32> codeSha256{};
    bool pinCode = false;
    bool unpinCode = false;
    bool updateWakePolicy = false;
    uint8_t wakePolicy = 0;
    bool updateIdleSleepS = false;
    uint32_t idleSleepS = 0;
    bool updateTier = false;
    uint8_t tier = 0;
    bool updateMemMax = false;
    uint64_t memMax = 0;
    bool restart = false;
  };

  struct ServiceUpdateResult {
    std::array<uint8_t, 32> codeSha256{};
    uint64_t pid = 0;
    uint64_t startedAtUs = 0;
    uint8_t wakePolicy = 0;
    uint32_t idleSleepS = 0;
    uint8_t tier = 0;
    uint64_t memMax = 0;
  };

  struct ServiceInfo {
    std::string path;
    std::string codePath;
    std::array<uint8_t, 32> codeSha256{};
    std::array<uint8_t, 32> programPubkey{};
    uint8_t state = 0;
    uint64_t pid = 0;
    uint64_t balance = 0;
    uint64_t startedAtUs = 0;
    uint32_t cpuBasisPoints = 0;
    uint64_t rssBytes = 0;
    uint16_t rpcPort = 0;
    uint8_t wakePolicy = 0;
    uint32_t idleSleepS = 0;
    uint8_t tier = 0;
    uint64_t memMax = 0;
  };

  CesComputeClient();
  ~CesComputeClient();

  CesComputeClient(const CesComputeClient&) = delete;
  CesComputeClient& operator=(const CesComputeClient&) = delete;

  // Open a UDP socket, wire up Rudp, and perform the signed CesPlex
  // bind handshake for "/ces/compute/1" against the target server.
  // `signerKey` becomes the channel principal — every verb on this
  // connection is signed by + bills against `signerKey.getPublicKeyAsHash()`.
  uint8_t connect(const std::string& host, uint16_t rpcPort,
                  const KeyPair& signerKey);

  // Drive verbs over a CesPlexChannel the caller owns and has already
  // bound — e.g. the compute child driving /ces/compute/1 over its own
  // CesPlex endpoint. Mutually exclusive with connect().
  void attach(CesPlexChannel& channel);

  // Tear down the channel and I/O threads. Safe to call more than once. It
  // first ends the channel with the server (HS_CLOSE), and the destructor
  // tears down without it.
  void disconnect();

  // Provide the server's 32-byte public key so response signatures
  // can be verified. Leaving this unset is permitted — responses are
  // then treated as unverifiable; one LOGERROR is emitted per response.
  void setServerPubkey(const minx::Hash& pk);

  // ---- Verbs ----
  //
  // The signing key is fixed at connect() time. Each verb is signed
  // by + bills against the bound key.

  uint8_t launch(const std::string& name,
                 uint64_t& outInstanceId, uint64_t& outStartedAtUs);

  uint8_t kill(uint64_t pid);

  uint8_t list(std::vector<InstanceInfo>& out);

  uint8_t stat(uint64_t pid, InstanceInfo& out);

  // Public enumeration of live instances for a given source path —
  // discovery + endpoints in one call. Each InstanceInfo carries the
  // instance id, uptime, last cpu/rss sample, and leased ports (sourceName
  // is set to `path`; fileBalance is left 0 — use stat(id) for that).
  // Returns CES_OK with an empty `out` if nothing is running under `path`.
  // No owner check; signer just pays the per-op fee.
  uint8_t instances(const std::string& path, std::vector<InstanceInfo>& out);

  // Paid call into a running instance: escrows `value` credits from the signer,
  // delivers `memo` (up to CES_L2_CALL_MAX_MEMO) to its on_l2call handler, and
  // returns the handler's reply bytes in `reply` (digest-verified). value may
  // be 0; the per-op fee is charged regardless and never refunded. The escrow
  // is refunded when the server gives one of these codes, one per cause:
  // CES_ERROR_UNSUPPORTED = the program defines no on_l2call;
  // CES_ERROR_COMPUTE_INSTANCE_NOT_FOUND = `pid` is not live when the server
  // gets the call (no charge) or hands it to the instance;
  // CES_ERROR_TIMEOUT = the instance ended before it started the call;
  // CES_ERROR_BALANCE_OVERFLOW, or another code of the transfer, = the program
  // account cannot take `value`.
  // The call has no time limit: it ends with the answer, the end of the instance, or
  // the connection (cancel(), a hang-up, the idle time, no payment for it), with
  // CES_ERROR_CONNECTION_LOST. A call that the program has not started gives
  // the credits back. A started call is final: it pays the program, and the program
  // goes on with it when its connection ends. One that ends with its instance returns
  // CES_OK with an empty reply. The payment lands in the program account when
  // on_l2call returns, or before, when the connection ends.
  // CES_ERROR_TIMEOUT also comes when the server stops in the middle of its answer.
  // With that, as with CES_ERROR_CONNECTION_LOST, the caller does not know the outcome.
  uint8_t call(uint64_t pid, uint64_t value, const ces::Bytes& memo,
               ces::Bytes& reply);

  // ---- Permanent Compute Service verbs (0x07..0x0e) ----

  uint8_t resolve(const std::string& target, ServiceResolveInfo& out);

  uint8_t serviceCreate(const ServiceCreateParams& params,
                        ServiceCreateResult& out);

  uint8_t serviceUpdate(const ServiceUpdateParams& params,
                        ServiceUpdateResult& out);

  uint8_t serviceStart(const std::string& target,
                       uint64_t& outPid, uint64_t& outStartedAtUs);

  uint8_t serviceStop(const std::string& target, bool& outWasRunning);

  uint8_t serviceList(std::vector<ServiceInfo>& out);

  uint8_t serviceDestroy(const std::string& target, uint64_t& outRefunded);

  uint8_t callByName(const std::string& target, uint64_t value,
                     const ces::Bytes& memo, ces::Bytes& reply);

  // Hang up on the call in flight, or on the next one, from any thread
  // (CesPlexChannel::cancel).
  void cancel();

  // How often a waiting call tells the server that its caller is there (a test hook).
  void _testSetNopEvery(std::chrono::milliseconds every);

  // Implementation detail; public only so the .cpp-local helpers can
  // take Impl& without forward-declaring everything inside the .cpp.
  class Impl;

private:
  std::unique_ptr<Impl> impl_;
};

} // namespace ces
