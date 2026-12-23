// test_ext_common.h -- shared harness for in-process Boost smoke tests of the
// shipped /s/ extensions (discovery, peerfunder, ...). Each test stands up real
// rpc-enabled CesServers running the real cesluajitd child, deploys an extension
// from extensions/<name>.lua via the production loader (cfg.extensions + a /s/
// drop), and asserts on ground-truth server state. These are smoke tests: enough
// to catch fundamental breakage (the extension launches, runs, and does its core
// job), not the exhaustive coverage a dedicated suite would add.

#pragma once

#include "test_common.h"
#include "test_compute_wait.h"
#include "test_e2e_common.h"   // ces::e2e::findBinary

#include <ces/extension_manager.h>
#include <ces/keys.h>
#include <ces/server.h>
#include <ces/l2/peer_handler.h>
#include <ces/util/sync_call.h>

#include <boost/asio/ip/address.hpp>
#include <boost/test/unit_test.hpp>

#include <fstream>
#include <memory>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include <unistd.h>

namespace ces {
namespace exttest {

struct ExtNode {
  fs::path dir;
  std::unique_ptr<CesServer> server;
  uint16_t mainPort = 0;
  uint16_t rpcPort = 0;
  minx::Hash pub;
};

inline std::string readExtSource(const std::string& name) {
  const std::string path =
    std::string(CES_SOURCE_DIR) + "/extensions/" + name + ".lua";
  std::ifstream f(path, std::ios::binary);
  BOOST_REQUIRE_MESSAGE(f.good(), "cannot open extension " + path);
  std::ostringstream ss;
  ss << f.rdbuf();
  return ss.str();
}

inline void writeFile(const fs::path& p, const std::string& content) {
  fs::create_directories(p.parent_path());
  std::ofstream f(p, std::ios::binary | std::ios::trunc);
  f << content;
}

// The key of the server of node `idx`.
inline KeyPair extNodeKey(int idx) {
  minx::Hash priv;
  priv.fill(static_cast<uint8_t>(0x41 + idx));
  return KeyPair(priv);
}

// Bring up a node running extension `name` (deployed from extensions/<name>.lua)
// with the given /s/<name>.conf contents. Full L2 stack + real cesluajitd. Pass
// name="" to start a plain server (e.g. a ping/peer target with no extension).
// computePorts > 0 leases the instance a UDP port range so it can do outbound
// client networking (ces.ping / ces.file_client); 0 = local-only (no ports).
// `prelude` is Lua that runs before the source of each extension.
inline void startExtNode(ExtNode& n, int idx, const std::string& childBin,
                         const std::vector<std::string>& names,
                         const std::string& conf,
                         uint16_t computePorts = 0, uint16_t mainPort = 0,
                         const std::string& prelude = "") {
  n.dir = makeUniqueTempDir("ext_" + std::to_string(idx));
  CesConfig cfg = makeTestConfig(n.dir, extNodeKey(idx).getPrivateKey(),
                                 std::numeric_limits<uint64_t>::max());
  cfg.rpcPort = 0;
  cfg.rpcAutoPort = true;
  cfg.serverName = "127.0.0.1";
  cfg.cesplexMounts = {
    {"/ces/file/1",    "builtin:file"},
    {"/ces/compute/1", "builtin:compute"},
    {"/ces/lua/1",     "builtin:lua"},
    {"/ces/peer/1",    "builtin:peer"},
  };
  cfg.cesFileStoreDir = (n.dir / "cesfilestore").string();
  cfg.cesFileStoreMaxBytes = 64ull * 1024 * 1024;
  cfg.feeFileRent = 0;
  cfg.feeFileWrite = 0;
  cfg.feeFileRead = 0;
  cfg.feeQuery = 0;
  cfg.feeDiscountEnabled = false;
  cfg.computeMaxInstances = 4;
  cfg.feeComputeSlotSec = 0;
  if (computePorts > 0) {
    cfg.computePortBase = findFreeUdpPortRange(computePorts);
    cfg.computePortCount = computePorts;
  } else {
    cfg.computePortBase = 0;
    cfg.computePortCount = 0;
  }
  cfg.cesComputeChildBinary = childBin;
  cfg.cesComputeWorkDir = (n.dir / "cescompute").string();

  for (const std::string& name : names) {
    if (name.empty()) continue;
    cfg.extensions.insert(name);
    writeFile(fs::path(cfg.cesFileStoreDir) / "s" / (name + ".lua"),
              prelude + readExtSource(name));
    writeFile(fs::path(cfg.cesFileStoreDir) / "s" / (name + ".conf"), conf);
  }

  n.server = std::make_unique<CesServer>(cfg);
  n.mainPort = n.server->start(mainPort);
  BOOST_REQUIRE_MESSAGE(n.mainPort > 0, "node " << idx << " main bind failed");
  n.rpcPort = n.server->_rpcBoundPort();
  BOOST_REQUIRE_MESSAGE(n.rpcPort > 0, "node " << idx << " rpc bind failed");
  n.pub = n.server->_serverKeyPair().getPublicKeyAsHash();
}

inline void startExtNode(ExtNode& n, int idx, const std::string& childBin,
                         const std::string& name, const std::string& conf,
                         uint16_t computePorts = 0, uint16_t mainPort = 0,
                         const std::string& prelude = "") {
  startExtNode(n, idx, childBin, std::vector<std::string>{name}, conf,
               computePorts, mainPort, prelude);
}

inline std::set<minx::Hash> peerSet(CesServer* s) {
  std::set<minx::Hash> out;
  for (const auto& p : s->_peerSnapshot()) out.insert(p.ckey);
  return out;
}

// Reads on the ledger strand, so a test can poll it while the server works.
inline int64_t balanceOnLedger(CesServer* s, const minx::Hash& pubkey) {
  return s->_adminQueryAccount(pubkey).balance;
}

// The pid of the running extension `name`, as soon as its listener is open.
inline uint64_t waitExtListening(ExtNode& n, const std::string& name) {
  const std::string source = "/s/" + name + ".lua";
  uint64_t pid = 0;
  BOOST_REQUIRE_MESSAGE(waitUntil([&] {
    for (const auto& i : n.server->computeHandler()->snapshot())
      if (i.source == source) pid = i.pid;
    return pid != 0;
  }), source << " does not run");
  BOOST_REQUIRE_MESSAGE(waitInstanceListening(*n.server, pid),
                        source << " does not listen");
  return pid;
}

// The number `key` in the status of the extension `name`, as soon as it answers.
inline int64_t extStat(CesServer* s, const std::string& name, const std::string& key) {
  std::vector<std::pair<std::string, std::string>> kv;
  BOOST_REQUIRE_MESSAGE(waitUntil([&] {
    kv.clear();
    return extensionStatus(s, name, kv);
  }), name << " gives no status");
  for (const auto& [k, v] : kv)
    if (k == key) return std::stoll(v);
  return -1;
}

// Fund a one-way gossip corridor `from` -> `to` with printed money (no mining):
//  - `from` gets `to` as a reachable peer whose SETTLEMENT endpoint is `to`'s
//    MAIN port (gossip rides the main/settlement port, not the rpc port), so a
//    fan-out from `from` reaches `to`.
//  - `to` is credited `from`'s reserve on its ledger, so `to` can COLLECT a
//    gossip whose immediate sender is `from` (else it rejects as insufficient).
inline void fundGossipCorridor(ExtNode& from, ExtNode& to, int64_t reserve) {
  const auto v6lo =
    boost::asio::ip::address(boost::asio::ip::address_v6::loopback());
  from.server->_testAddPeerWithRpc(
    to.pub, "[::1]:" + std::to_string(to.mainPort), v6lo, to.mainPort);
  to.server->_brr(from.pub, reserve);
}

// Make all nodes mutual CES peers over /ces/peer/1 and wait for a full mesh.
inline void meshPeers(std::vector<std::unique_ptr<ExtNode>>& nodes) {
  const int N = static_cast<int>(nodes.size());
  const auto v6lo = boost::asio::ip::address(boost::asio::ip::address_v6::loopback());
  for (int i = 0; i < N; i++)
    for (int j = 0; j < N; j++)
      if (i != j)
        nodes[i]->server->_testAddPeerWithRpc(
            nodes[j]->pub, "[::1]:" + std::to_string(nodes[j]->rpcPort), v6lo, nodes[j]->rpcPort);
  for (auto& n : nodes) n->server->peerHandler()->reconcileNow();
  BOOST_REQUIRE_MESSAGE(waitUntil([&] {
    for (int i = 0; i < N; i++)
      for (int j = 0; j < N; j++)
        if (i != j && !nodes[i]->server->peerHandler()->isLinked(nodes[j]->pub)) return false;
    return true;
  }), "the nodes did not form a full peer mesh");
}

inline void stopExt(ExtNode& n) {
  if (n.server) n.server->stop();
  boost::system::error_code ec;
  fs::remove_all(n.dir, ec);
}

// How many bytes of memory the extension `name` has more after a peer sent it 60 lists of
// 7000 servers each. `head` comes before each list. No tick runs meanwhile.
inline int64_t growthFromPeerLists(const std::string& name, const std::string& head) {
  const std::string bin = ces::e2e::findBinary("cesluajitd");
  std::vector<std::unique_ptr<ExtNode>> nodes;
  for (int i = 0; i < 2; ++i) nodes.push_back(std::make_unique<ExtNode>());
  // The status says how many lists the program has read.
  startExtNode(*nodes[0], 0, bin, name, "tick_ms = 3600000\n", 0, 0, R"lua(
do
  local admin, listen, lists = ces.extension_admin, ces.peer.listen, 0
  ces.peer.listen = function(service, fn)
    return listen(service, function(...) fn(...) lists = lists + 1 end)
  end
  ces.extension_admin = function(spec)
    local status = spec.status
    spec.status = function() local s = status() s.lists = tostring(lists) return s end
    return admin(spec)
  end
end
)lua");
  startExtNode(*nodes[1], 1, bin, "", "");
  const uint64_t pid = waitExtListening(*nodes[0], name);
  meshPeers(nodes);

  const auto ospid = nodes[0]->server->computeHandler()->testInstanceOsPid(pid);
  auto resident = [&] {
    int64_t total = 0, pages = 0;
    std::ifstream("/proc/" + std::to_string(ospid) + "/statm") >> total >> pages;
    return pages * ::sysconf(_SC_PAGESIZE);
  };
  const int64_t before = resident();
  constexpr int kLists = 60, kServers = 7000;
  std::mt19937_64 rng(1);
  for (int i = 0; i < kLists; ++i) {
    // [u16 count], then for each server [32 key][u8 it speaks][u16 length of the address]
    std::string list = head;
    list += static_cast<char>(kServers >> 8);
    list += static_cast<char>(kServers & 0xFF);
    for (int k = 0; k < kServers; ++k) {
      for (int w = 0; w < 4; ++w) {
        const uint64_t r = rng();
        list.append(reinterpret_cast<const char*>(&r), sizeof(r));
      }
      list += std::string("\1\0\0", 3);
    }
    runSync(nodes[1]->server->_rpcTaskIOExecutor(), [&] {
      nodes[1]->server->peerHandler()->sendMessage(
        nodes[0]->pub, name, reinterpret_cast<const uint8_t*>(list.data()), list.size());
    });
  }
  BOOST_REQUIRE(waitUntil([&] {
    return extStat(nodes[0]->server.get(), name, "lists") == kLists;
  }));
  const int64_t growth = resident() - before;
  for (auto& n : nodes) stopExt(*n);
  return growth;
}

}  // namespace exttest
}  // namespace ces
