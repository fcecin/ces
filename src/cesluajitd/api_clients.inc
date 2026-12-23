// ---------------------------------------------------------------------------
// ces.file_client / ces.compute_client — OUTBOUND clients of remote (or this)
// CES servers' /ces/file/1 and /ces/compute/1 handlers. Distinct from the
// LOCAL owner-authority ces.file_* (in-process, billed to the source file):
// these dial a server as the program's OWN identity over the instance's
// reserved rpc-port endpoint (firewall-correct), reusing the SAME C++ verb
// codec (CesFileClient / CesComputeClient) cesh uses — one source of truth.
//
// A handle is a Lua table {id, <verb methods>, close}. The C++ channel+client
// live in a registry keyed by id (Lua-thread-only). Verb methods block the Lua
// thread on the round-trip (the endpoint strand is separate). close() ends the
// channel and destroys it ON the endpoint strand (its RudpStream is touched
// there).
// ---------------------------------------------------------------------------

// inflight: an offloaded verb is running on a worker thread (set/cleared only on
// the Lua thread). At most one in flight per handle — a second verb on a busy
// handle errors instead of racing a second worker on the same client. closePending:
// close() was called while inflight; the close is deferred to completion so the
// worker's raw client pointer can't be freed under it. For a compute client the
// verb in flight is also told to end (a call has no time limit). Together these stop a
// program from corrupting the host by sharing a handle across coroutines.
struct LuaFileClientEntry {
  std::unique_ptr<ces::CesPlexChannel> ch;
  std::unique_ptr<ces::CesFileClient> fc;
  bool inflight = false;
  bool closePending = false;
};
struct LuaComputeClientEntry {
  std::unique_ptr<ces::CesPlexChannel> ch;
  std::unique_ptr<ces::CesComputeClient> cc;
  bool inflight = false;
  bool closePending = false;
};
struct LuaThinkClientEntry {
  std::unique_ptr<ces::CesPlexChannel> ch;
  std::unique_ptr<ces::CesThinkClient> tc;
  bool inflight = false;
  bool closePending = false;
};
std::map<uint64_t, LuaFileClientEntry>    g_file_clients;     // Lua-thread-only
std::map<uint64_t, LuaComputeClientEntry> g_compute_clients;  // Lua-thread-only
std::map<uint64_t, LuaThinkClientEntry>   g_think_clients;    // Lua-thread-only
uint64_t g_client_next_id = 1;

// The id of the handle at `idx`. The first read puts the number in the place of
// the handle, so an __index of the program cannot give one verb two ids.
uint64_t client_handle_id(lua_State* L, int idx) {
  if (lua_type(L, idx) != LUA_TNUMBER) {
    lua_getfield(L, idx, "id");
    lua_pushnumber(L, lua_tonumber(L, -1));
    lua_replace(L, idx);
    lua_pop(L, 1);
  }
  return static_cast<uint64_t>(lua_tonumber(L, idx));
}
uint64_t client_arg_u64(lua_State* L, int idx) {
  const lua_Number v = luaL_checknumber(L, idx);
  if (!(v >= 0 && v <= 9.2233720368547e18)) luaL_argerror(L, idx, "out of range");  // NaN too
  return static_cast<uint64_t>(v);
}
int client_push_closed(lua_State* L) {
  lua_pushnil(L);
  lua_pushstring(L, "client closed");
  return 2;
}
int client_push_err(lua_State* L, uint8_t rc) {
  lua_pushnil(L);
  lua_pushinteger(L, rc);
  return 2;
}

// Resolve + bind a CesPlexChannel for `proto`, signed by the program key. Null on
// any failure, and `fail` then gives Lua the reason: the CES code of the bind, or a
// text for an address that does not resolve. The endpoint must be open (client_dial).
// It runs on a worker thread too.
std::unique_ptr<ces::CesPlexChannel> client_open_channel(
    const std::string& addr, const uint8_t* pk, const char* proto,
    OffloadDeliver& fail) {
  minx::SockAddr peer;
  try {
    auto ep = ces::Resolver::resolveUdp(addr);
    auto a = ep.address();
    if (a.is_v4())
      a = boost::asio::ip::make_address_v6(boost::asio::ip::v4_mapped,
                                           a.to_v4());
    peer = minx::SockAddr(a, ep.port());
  } catch (const std::exception&) {
    fail = deliverUnresolved();
    return nullptr;
  }
  auto ch = std::make_unique<ces::CesPlexChannel>(*g_luarpc_io, g_luarpc_rudp);
  ch->setOpenedHook([](const minx::SockAddr& to, uint32_t channel) {
    luarpc_track_outbound(to, channel, "client:out");
  });
  if (pk) {
    minx::Hash h{};
    std::memcpy(h.data(), pk, 32);
    ch->setServerPubkey(h);
  }
  uint8_t rc = ch->select(peer, proto, *g_luarpc_signer);
  if (rc != ces::CES_OK) {
    fail = deliverCode(rc);
    // Destroy the half-open channel on the endpoint strand (its RudpStream is
    // touched there), not here on the Lua thread.
    boost::asio::post(*g_luarpc_io, [c = std::move(ch)]() { (void)c; });
    return nullptr;
  }
  return ch;
}

// Read the (addr, optional server_pubkey) args common to both constructors.
// Returns false + leaves (nil, err) on the stack on a bad pubkey.
bool client_read_dial_args(lua_State* L, std::string& addr,
                           const uint8_t** pk, uint8_t pkbuf[32]) {
  size_t alen = 0;
  const char* a = luaL_checklstring(L, 1, &alen);
  addr.assign(a, alen);
  *pk = nullptr;
  if (!lua_isnoneornil(L, 2)) {
    size_t plen = 0;
    const char* p = luaL_checklstring(L, 2, &plen);
    if (plen != 32) {
      lua_pushnil(L);
      lua_pushstring(L, "server pubkey must be 32 bytes");
      return false;
    }
    std::memcpy(pkbuf, p, 32);
    *pk = pkbuf;
  }
  return true;
}

LuaFileClientEntry* file_entry(uint64_t id) {
  auto it = g_file_clients.find(id);
  return it == g_file_clients.end() ? nullptr : &it->second;
}
LuaComputeClientEntry* compute_entry(uint64_t id) {
  auto it = g_compute_clients.find(id);
  return it == g_compute_clients.end() ? nullptr : &it->second;
}

// End a registry entry's channel and destroy the channel/client on the
// endpoint strand (its RudpStream is touched there). Generic over the entry
// maps.
template <typename Map>
void client_close(Map& reg, uint64_t id) {
  auto it = reg.find(id);
  if (it == reg.end()) return;
  auto entry = std::move(it->second);
  reg.erase(it);
  if (g_luarpc_io)
    boost::asio::post(*g_luarpc_io, [e = std::move(entry)]() {
      if (e.ch) e.ch->close();   // the program closed the handle
    });
  // else: no endpoint → entry destroyed here (harmless; can't really happen).
}

// Run a verb-client round-trip. The handle is arg 1; its entry + arg parse
// happen on the Lua thread BEFORE this (the registry is Lua-thread-only), and
// `job` captures the raw client pointer + by-value args. From a coroutine the
// blocking call is offloaded to the worker pool and the coroutine yields;
// otherwise it runs inline (main-chunk degenerate case).
//
// The raw pointer the worker holds stays valid because this serializes per
// handle: at most one offloaded verb in flight per handle (a second verb on a
// busy handle returns "busy", never a second worker on the same client), and a
// close() that arrives while a verb is in flight is DEFERRED (closePending) to
// completion. So a program sharing a handle across coroutines can never free the
// client under a worker or run two workers on one client. inflight/closePending
// are touched only on the Lua thread (here + the deliver + close).
template <typename Map>
int client_call(lua_State* L, Map& reg, OffloadJob job) {
  uint64_t id = client_handle_id(L, 1);
  auto it = reg.find(id);
  if (it == reg.end()) return client_push_closed(L);
  // A worker uses this client now, so no other call can, on any thread.
  if (it->second.inflight) {
    lua_pushnil(L);
    lua_pushstring(L, "busy");
    return 2;
  }
  if (io_yieldable(L)) {
    g_pool_client.ensure(g_client_pool_size);   // can throw, so before the marks
    it->second.inflight = true;
    g_parked.insert(L);
    g_pool_client.submit(L, [job = std::move(job), &reg, id]() -> OffloadDeliver {
      // worker: the blocking verb. A throw goes through the deliver below too,
      // which ends the call of the handle.
      OffloadDeliver d;
      try {
        d = job();
      } catch (const std::exception& e) {
        d = [msg = std::string(e.what())](lua_State* L) -> int {
          lua_pushnil(L); lua_pushlstring(L, msg.data(), msg.size());
          return 2;
        };
      }
      return [d = std::move(d), &reg, id](lua_State* L) -> int {
        auto it = reg.find(id);                        // Lua thread (at resume)
        if (it != reg.end()) {
          it->second.inflight = false;
          if (it->second.closePending) client_close(reg, id);  // deferred close
        }
        return d(L);                                   // verb results (no client ref)
      };
    });
    return lua_yield(L, 0);
  }
  OffloadDeliver deliver = job();
  flush_net_usage();   // the program may have no loop
  return deliver(L);
}

// ---- ces.file_client verbs ----

int lua_fc_create(lua_State* L) {
  auto* e = file_entry(client_handle_id(L, 1));
  if (!e) return client_push_closed(L);
  size_t nlen = 0; const char* name = luaL_checklstring(L, 2, &nlen);
  uint64_t size = client_arg_u64(L, 3);
  uint64_t price = client_arg_u64(L, 4);
  uint64_t deposit = client_arg_u64(L, 5);
  ces::CesFileClient* fc = e->fc.get();
  return client_call(L, g_file_clients, [fc, nm = std::string(name, nlen), size, price,
                         deposit]() -> OffloadDeliver {
    uint64_t fb = 0, cost = 0;
    uint8_t rc = fc->create(nm, size, price, deposit, fb, cost);
    if (rc != ces::CES_OK)
      return [rc](lua_State* L) { return client_push_err(L, rc); };
    return [fb, cost](lua_State* L) -> int {
      lua_pushnumber(L, static_cast<lua_Number>(fb));
      lua_pushnumber(L, static_cast<lua_Number>(cost));
      return 2;
    };
  });
}

int lua_fc_write(lua_State* L) {
  auto* e = file_entry(client_handle_id(L, 1));
  if (!e) return client_push_closed(L);
  size_t nlen = 0; const char* name = luaL_checklstring(L, 2, &nlen);
  uint64_t offset = client_arg_u64(L, 3);
  size_t blen = 0; const char* b = luaL_checklstring(L, 4, &blen);
  if (blen == 0 || blen > (1024 * 1024)) {
    lua_pushnil(L); lua_pushstring(L, "data must be 1..1048576 bytes"); return 2;
  }
  ces::Bytes content(reinterpret_cast<const uint8_t*>(b),
                     reinterpret_cast<const uint8_t*>(b) + blen);
  ces::CesFileClient* fc = e->fc.get();
  return client_call(L, g_file_clients, [fc, nm = std::string(name, nlen), offset,
                         content]() -> OffloadDeliver {
    uint64_t fb = 0;
    uint8_t rc = fc->write(nm, offset, content, fb);
    if (rc != ces::CES_OK)
      return [rc](lua_State* L) { return client_push_err(L, rc); };
    return [fb](lua_State* L) -> int {
      lua_pushnumber(L, static_cast<lua_Number>(fb)); return 1;
    };
  });
}

int lua_fc_read(lua_State* L) {
  auto* e = file_entry(client_handle_id(L, 1));
  if (!e) return client_push_closed(L);
  size_t nlen = 0; const char* name = luaL_checklstring(L, 2, &nlen);
  uint64_t offset = client_arg_u64(L, 3);
  uint64_t length64 = client_arg_u64(L, 4);
  if (length64 == 0 || length64 > (1024 * 1024)) {
    lua_pushnil(L); lua_pushstring(L, "length must be 1..1048576 bytes"); return 2;
  }
  uint32_t length = static_cast<uint32_t>(length64);
  std::optional<uint64_t> most;   // the most that it pays per KB
  if (!lua_isnoneornil(L, 5)) most = client_arg_u64(L, 5);
  ces::CesFileClient* fc = e->fc.get();
  return client_call(L, g_file_clients, [fc, nm = std::string(name, nlen), offset,
                         length, most]() -> OffloadDeliver {
    ces::Bytes content;
    minx::Hash rangeHash{};
    uint8_t rc = fc->read(nm, offset, length, content, rangeHash, most);
    if (rc != ces::CES_OK)
      return [rc](lua_State* L) { return client_push_err(L, rc); };
    return [content, rangeHash](lua_State* L) -> int {
      lua_pushlstring(L, reinterpret_cast<const char*>(content.data()),
                      content.size());
      lua_pushlstring(L, reinterpret_cast<const char*>(rangeHash.data()),
                      rangeHash.size());
      return 2;
    };
  });
}

int lua_fc_append(lua_State* L) {
  auto* e = file_entry(client_handle_id(L, 1));
  if (!e) return client_push_closed(L);
  size_t nlen = 0; const char* name = luaL_checklstring(L, 2, &nlen);
  size_t blen = 0; const char* b = luaL_checklstring(L, 3, &blen);
  if (blen == 0 || blen > (1024 * 1024)) {
    lua_pushnil(L); lua_pushstring(L, "data must be 1..1048576 bytes"); return 2;
  }
  ces::Bytes content(reinterpret_cast<const uint8_t*>(b),
                     reinterpret_cast<const uint8_t*>(b) + blen);
  ces::CesFileClient* fc = e->fc.get();
  return client_call(L, g_file_clients, [fc, nm = std::string(name, nlen),
                         content]() -> OffloadDeliver {
    uint64_t fb = 0, newSize = 0;
    uint8_t rc = fc->append(nm, content, fb, newSize);
    if (rc != ces::CES_OK)
      return [rc](lua_State* L) { return client_push_err(L, rc); };
    return [fb, newSize](lua_State* L) -> int {
      lua_pushnumber(L, static_cast<lua_Number>(fb));
      lua_pushnumber(L, static_cast<lua_Number>(newSize));
      return 2;
    };
  });
}

int lua_fc_resize(lua_State* L) {
  auto* e = file_entry(client_handle_id(L, 1));
  if (!e) return client_push_closed(L);
  size_t nlen = 0; const char* name = luaL_checklstring(L, 2, &nlen);
  uint64_t newSize = client_arg_u64(L, 3);
  ces::CesFileClient* fc = e->fc.get();
  return client_call(L, g_file_clients, [fc, nm = std::string(name, nlen),
                         newSize]() -> OffloadDeliver {
    uint64_t outSize = 0;
    uint8_t rc = fc->resize(nm, newSize, outSize);
    if (rc != ces::CES_OK)
      return [rc](lua_State* L) { return client_push_err(L, rc); };
    return [outSize](lua_State* L) -> int {
      lua_pushnumber(L, static_cast<lua_Number>(outSize)); return 1;
    };
  });
}

int lua_fc_deposit(lua_State* L) {
  auto* e = file_entry(client_handle_id(L, 1));
  if (!e) return client_push_closed(L);
  size_t nlen = 0; const char* name = luaL_checklstring(L, 2, &nlen);
  uint64_t amount = client_arg_u64(L, 3);
  ces::CesFileClient* fc = e->fc.get();
  return client_call(L, g_file_clients, [fc, nm = std::string(name, nlen),
                         amount]() -> OffloadDeliver {
    uint64_t fb = 0;
    uint8_t rc = fc->deposit(nm, amount, fb);
    if (rc != ces::CES_OK)
      return [rc](lua_State* L) { return client_push_err(L, rc); };
    return [fb](lua_State* L) -> int {
      lua_pushnumber(L, static_cast<lua_Number>(fb)); return 1;
    };
  });
}

int lua_fc_withdraw(lua_State* L) {
  auto* e = file_entry(client_handle_id(L, 1));
  if (!e) return client_push_closed(L);
  size_t nlen = 0; const char* name = luaL_checklstring(L, 2, &nlen);
  uint64_t amount = client_arg_u64(L, 3);
  ces::CesFileClient* fc = e->fc.get();
  return client_call(L, g_file_clients, [fc, nm = std::string(name, nlen),
                         amount]() -> OffloadDeliver {
    uint64_t fb = 0;
    uint8_t rc = fc->withdraw(nm, amount, fb);
    if (rc != ces::CES_OK)
      return [rc](lua_State* L) { return client_push_err(L, rc); };
    return [fb](lua_State* L) -> int {
      lua_pushnumber(L, static_cast<lua_Number>(fb)); return 1;
    };
  });
}

int lua_fc_set_price(lua_State* L) {
  auto* e = file_entry(client_handle_id(L, 1));
  if (!e) return client_push_closed(L);
  size_t nlen = 0; const char* name = luaL_checklstring(L, 2, &nlen);
  uint64_t newPrice = client_arg_u64(L, 3);
  ces::CesFileClient* fc = e->fc.get();
  return client_call(L, g_file_clients, [fc, nm = std::string(name, nlen),
                         newPrice]() -> OffloadDeliver {
    uint64_t outPrice = 0;
    uint8_t rc = fc->setPrice(nm, newPrice, outPrice);
    if (rc != ces::CES_OK)
      return [rc](lua_State* L) { return client_push_err(L, rc); };
    return [outPrice](lua_State* L) -> int {
      lua_pushnumber(L, static_cast<lua_Number>(outPrice)); return 1;
    };
  });
}

int lua_fc_delete(lua_State* L) {
  auto* e = file_entry(client_handle_id(L, 1));
  if (!e) return client_push_closed(L);
  size_t nlen = 0; const char* name = luaL_checklstring(L, 2, &nlen);
  ces::CesFileClient* fc = e->fc.get();
  return client_call(L, g_file_clients, [fc, nm = std::string(name, nlen)]() -> OffloadDeliver {
    uint64_t refunded = 0;
    uint8_t rc = fc->deleteFile(nm, refunded);
    if (rc != ces::CES_OK)
      return [rc](lua_State* L) { return client_push_err(L, rc); };
    return [refunded](lua_State* L) -> int {
      lua_pushnumber(L, static_cast<lua_Number>(refunded)); return 1;
    };
  });
}

int lua_fc_stat(lua_State* L) {
  auto* e = file_entry(client_handle_id(L, 1));
  if (!e) return client_push_closed(L);
  size_t nlen = 0; const char* name = luaL_checklstring(L, 2, &nlen);
  ces::CesFileClient* fc = e->fc.get();
  return client_call(L, g_file_clients, [fc, nm = std::string(name, nlen)]() -> OffloadDeliver {
    ces::CesFileClient::StatInfo info;
    uint8_t rc = fc->stat(nm, info);
    if (rc != ces::CES_OK)
      return [rc](lua_State* L) { return client_push_err(L, rc); };
    return [info](lua_State* L) -> int {
      lua_newtable(L);
      lua_pushlstring(L, reinterpret_cast<const char*>(info.ownerPubkey.data()),
                      info.ownerPubkey.size());
      lua_setfield(L, -2, "owner_pubkey");
      lua_pushnumber(L, static_cast<lua_Number>(info.fileBalance));
      lua_setfield(L, -2, "file_balance");
      lua_pushnumber(L, static_cast<lua_Number>(info.pricePerKb));
      lua_setfield(L, -2, "price_per_kb");
      lua_pushnumber(L, static_cast<lua_Number>(info.size));
      lua_setfield(L, -2, "size");
      lua_pushnumber(L, static_cast<lua_Number>(info.createdUs));
      lua_setfield(L, -2, "created_us");
      lua_pushnumber(L, static_cast<lua_Number>(info.modifiedUs));
      lua_setfield(L, -2, "modified_us");
      return 1;
    };
  });
}

int lua_fc_close(lua_State* L) {
  uint64_t id = client_handle_id(L, 1);
  auto it = g_file_clients.find(id);
  if (it == g_file_clients.end()) return 0;
  if (it->second.inflight) { it->second.closePending = true; return 0; }  // defer
  client_close(g_file_clients, id);
  return 0;
}

void push_file_handle(lua_State* L, uint64_t id) {
  lua_newtable(L);
  lua_pushnumber(L, static_cast<lua_Number>(id)); lua_setfield(L, -2, "id");
  lua_pushcfunction(L, guarded<lua_fc_create>);    lua_setfield(L, -2, "create");
  lua_pushcfunction(L, guarded<lua_fc_write>);     lua_setfield(L, -2, "write");
  lua_pushcfunction(L, guarded<lua_fc_read>);      lua_setfield(L, -2, "read");
  lua_pushcfunction(L, guarded<lua_fc_append>);    lua_setfield(L, -2, "append");
  lua_pushcfunction(L, guarded<lua_fc_resize>);    lua_setfield(L, -2, "resize");
  lua_pushcfunction(L, guarded<lua_fc_deposit>);   lua_setfield(L, -2, "deposit");
  lua_pushcfunction(L, guarded<lua_fc_withdraw>);  lua_setfield(L, -2, "withdraw");
  lua_pushcfunction(L, guarded<lua_fc_set_price>); lua_setfield(L, -2, "set_price");
  lua_pushcfunction(L, guarded<lua_fc_delete>);    lua_setfield(L, -2, "delete");
  lua_pushcfunction(L, guarded<lua_fc_stat>);      lua_setfield(L, -2, "stat");
  lua_pushcfunction(L, guarded<lua_fc_close>);     lua_setfield(L, -2, "close");
}

// Dial `proto` and build a verb-client handle. The blocking bind (ch->select)
// is offloaded to the client pool from a coroutine, so dialing never freezes
// the loop; from the main chunk it binds inline. `makeHandle` registers the
// bound channel and pushes the Lua handle — it always runs on the Lua thread
// (inline, or in the deliver). The half-open channel on a bind failure is
// destroyed inside client_open_channel on the endpoint strand.
using ChannelHandleFn =
  std::function<int(lua_State*, std::unique_ptr<ces::CesPlexChannel>)>;
int client_dial(lua_State* L, const std::string& addr, const uint8_t* pk,
                const char* proto, ChannelHandleFn makeHandle) {
  luarpc_ensure_endpoint();   // Lua thread: lazy endpoint setup (idempotent)
  if (!g_luarpc_io || !g_luarpc_rudp || !g_luarpc_signer) {
    lua_pushnil(L);
    lua_pushstring(L, "networking disabled: instance has no rpc port");
    return 2;
  }
  std::array<uint8_t, 32> pkbuf{};
  bool hasPk = (pk != nullptr);
  if (hasPk) std::memcpy(pkbuf.data(), pk, 32);
  std::string protoStr(proto);

  if (io_yieldable(L)) {
    lua_State* co = L;
    g_pool_client.ensure(g_client_pool_size);
    g_parked.insert(co);
    g_pool_client.submit(co, [addr, pkbuf, hasPk, protoStr, makeHandle]()
                                -> OffloadDeliver {
      OffloadDeliver fail;
      auto ch = client_open_channel(addr, hasPk ? pkbuf.data() : nullptr,
                                    protoStr.c_str(), fail);
      if (!ch) return fail;
      auto holder =
        std::make_shared<std::unique_ptr<ces::CesPlexChannel>>(std::move(ch));
      return [holder, makeHandle](lua_State* L) -> int {
        return makeHandle(L, std::move(*holder));
      };
    });
    return lua_yield(L, 0);
  }

  OffloadDeliver fail;
  auto ch = client_open_channel(addr, pk, proto, fail);
  if (!ch) return fail(L);
  return makeHandle(L, std::move(ch));
}

int lua_ces_file_client(lua_State* L) {
  std::string addr; const uint8_t* pk = nullptr; uint8_t pkbuf[32];
  if (!client_read_dial_args(L, addr, &pk, pkbuf)) return 2;
  return client_dial(L, addr, pk, "/ces/file/1",
    [](lua_State* L, std::unique_ptr<ces::CesPlexChannel> ch) -> int {
      auto fc = std::make_unique<ces::CesFileClient>();
      fc->attach(*ch);
      uint64_t id = g_client_next_id++;
      auto& e = g_file_clients[id];
      e.ch = std::move(ch);
      e.fc = std::move(fc);
      push_file_handle(L, id);
      return 1;
    });
}

// ---- ces.compute_client verbs ----

void push_instance_info(lua_State* L,
                        const ces::CesComputeClient::InstanceInfo& info) {
  lua_newtable(L);
  lua_pushnumber(L, static_cast<lua_Number>(info.pid));
  lua_setfield(L, -2, "pid");
  lua_pushlstring(L, info.sourceName.data(), info.sourceName.size());
  lua_setfield(L, -2, "source_name");
  lua_pushnumber(L, static_cast<lua_Number>(info.startedAtUs));
  lua_setfield(L, -2, "started_at_us");
  lua_pushnumber(L, static_cast<lua_Number>(info.fileBalance));
  lua_setfield(L, -2, "file_balance");
  lua_pushnumber(L, static_cast<lua_Number>(info.cpuBasisPoints));
  lua_setfield(L, -2, "cpu_basis_points");
  lua_pushnumber(L, static_cast<lua_Number>(info.rssBytes));
  lua_setfield(L, -2, "rss_bytes");
  lua_pushnumber(L, static_cast<lua_Number>(info.clientPort));
  lua_setfield(L, -2, "client_port");
  lua_pushnumber(L, static_cast<lua_Number>(info.rpcPort));
  lua_setfield(L, -2, "rpc_port");
  lua_pushlstring(L, reinterpret_cast<const char*>(info.programPubkey.data()),
                  info.programPubkey.size());
  lua_setfield(L, -2, "program_pubkey");
}

int lua_cc_launch(lua_State* L) {
  auto* e = compute_entry(client_handle_id(L, 1));
  if (!e) return client_push_closed(L);
  size_t nlen = 0; const char* name = luaL_checklstring(L, 2, &nlen);
  ces::CesComputeClient* cc = e->cc.get();
  return client_call(L, g_compute_clients, [cc, nm = std::string(name, nlen)]() -> OffloadDeliver {
    uint64_t id = 0, startedAt = 0;
    uint8_t rc = cc->launch(nm, id, startedAt);
    if (rc != ces::CES_OK)
      return [rc](lua_State* L) { return client_push_err(L, rc); };
    return [id, startedAt](lua_State* L) -> int {
      lua_pushnumber(L, static_cast<lua_Number>(id));
      lua_pushnumber(L, static_cast<lua_Number>(startedAt));
      return 2;
    };
  });
}

int lua_cc_kill(lua_State* L) {
  auto* e = compute_entry(client_handle_id(L, 1));
  if (!e) return client_push_closed(L);
  uint64_t id = client_arg_u64(L, 2);
  ces::CesComputeClient* cc = e->cc.get();
  return client_call(L, g_compute_clients, [cc, id]() -> OffloadDeliver {
    uint8_t rc = cc->kill(id);
    if (rc != ces::CES_OK)
      return [rc](lua_State* L) { return client_push_err(L, rc); };
    return [](lua_State* L) -> int { lua_pushboolean(L, 1); return 1; };
  });
}

int lua_cc_stat(lua_State* L) {
  auto* e = compute_entry(client_handle_id(L, 1));
  if (!e) return client_push_closed(L);
  uint64_t id = client_arg_u64(L, 2);
  ces::CesComputeClient* cc = e->cc.get();
  return client_call(L, g_compute_clients, [cc, id]() -> OffloadDeliver {
    ces::CesComputeClient::InstanceInfo info;
    uint8_t rc = cc->stat(id, info);
    if (rc != ces::CES_OK)
      return [rc](lua_State* L) { return client_push_err(L, rc); };
    return [info](lua_State* L) -> int { push_instance_info(L, info); return 1; };
  });
}

int lua_cc_list(lua_State* L) {
  auto* e = compute_entry(client_handle_id(L, 1));
  if (!e) return client_push_closed(L);
  ces::CesComputeClient* cc = e->cc.get();
  return client_call(L, g_compute_clients, [cc]() -> OffloadDeliver {
    std::vector<ces::CesComputeClient::InstanceInfo> infos;
    uint8_t rc = cc->list(infos);
    if (rc != ces::CES_OK)
      return [rc](lua_State* L) { return client_push_err(L, rc); };
    return [infos](lua_State* L) -> int {
      lua_newtable(L);
      for (size_t i = 0; i < infos.size(); ++i) {
        push_instance_info(L, infos[i]);
        lua_rawseti(L, -2, static_cast<int>(i + 1));
      }
      return 1;
    };
  });
}

int lua_cc_instances(lua_State* L) {
  auto* e = compute_entry(client_handle_id(L, 1));
  if (!e) return client_push_closed(L);
  size_t plen = 0; const char* path = luaL_checklstring(L, 2, &plen);
  ces::CesComputeClient* cc = e->cc.get();
  return client_call(L, g_compute_clients, [cc, p = std::string(path, plen)]() -> OffloadDeliver {
    std::vector<ces::CesComputeClient::InstanceInfo> infos;
    uint8_t rc = cc->instances(p, infos);
    if (rc != ces::CES_OK)
      return [rc](lua_State* L) { return client_push_err(L, rc); };
    return [infos](lua_State* L) -> int {
      lua_newtable(L);
      for (size_t i = 0; i < infos.size(); ++i) {
        push_instance_info(L, infos[i]);
        // INSTANCES gives no balance. A 0 would say that there are no credits.
        lua_pushnil(L);
        lua_setfield(L, -2, "file_balance");
        lua_rawseti(L, -2, static_cast<int>(i + 1));
      }
      return 1;
    };
  });
}

void push_resolve_info(lua_State* L,
                       const ces::CesComputeClient::ServiceResolveInfo& info) {
  lua_newtable(L);
  lua_pushlstring(L, info.path.data(), info.path.size());
  lua_setfield(L, -2, "path");
  lua_pushboolean(L, info.isService ? 1 : 0);
  lua_setfield(L, -2, "is_service");
  lua_pushstring(L, info.state == 2 ? "online" : info.state == 1 ? "hibernated" : "offline");
  lua_setfield(L, -2, "state");
  lua_pushnumber(L, static_cast<lua_Number>(info.pid));
  lua_setfield(L, -2, "pid");
  lua_pushnumber(L, static_cast<lua_Number>(info.rpcPort));
  lua_setfield(L, -2, "rpc_port");
  lua_pushnumber(L, static_cast<lua_Number>(info.plexPort));
  lua_setfield(L, -2, "plex_port");
  // A flat program comes with no key. Zeros would look like a key to pay.
  if (info.programPubkey != std::array<uint8_t, 32>{}) {
    lua_pushlstring(L, reinterpret_cast<const char*>(info.programPubkey.data()),
                    info.programPubkey.size());
    lua_setfield(L, -2, "program_pubkey");
  }
  if (!info.redirect.empty()) {
    lua_pushlstring(L, info.redirect.data(), info.redirect.size());
    lua_setfield(L, -2, "redirect");
  }
}

// cc:resolve(target) -> table | nil, code. What the name leads to now. It starts
// nothing.
int lua_cc_resolve(lua_State* L) {
  auto* e = compute_entry(client_handle_id(L, 1));
  if (!e) return client_push_closed(L);
  size_t tlen = 0; const char* target = luaL_checklstring(L, 2, &tlen);
  ces::CesComputeClient* cc = e->cc.get();
  return client_call(L, g_compute_clients, [cc, t = std::string(target, tlen)]() -> OffloadDeliver {
    ces::CesComputeClient::ServiceResolveInfo info;
    uint8_t rc = cc->resolve(t, info);
    if (rc == ces::CES_OK && !info.exists) rc = ces::CES_ERROR_TARGET_NOT_FOUND;
    if (rc != ces::CES_OK)
      return [rc](lua_State* L) { return client_push_err(L, rc); };
    return [info](lua_State* L) -> int { push_resolve_info(L, info); return 1; };
  });
}

// The target of a call: a pid as a number or as its digits, which it returns, or
// a name, which goes to `name`. cesh reads a target in the same way.
uint64_t client_arg_target(lua_State* L, int idx, std::string& name) {
  size_t n = 0;
  const char* s = lua_type(L, idx) == LUA_TSTRING ? lua_tolstring(L, idx, &n) : nullptr;
  if (!s || std::strspn(s, "0123456789") == n) return client_arg_u64(L, idx);
  name.assign(s, n);
  return 0;
}

// cc:call(target, raw [, memo]) -> reply | nil, code. A paid call to a program: its
// on_l2call gets the memo, the program key as info.payer, and `raw` from the
// program key's account on that server. A name starts a service that sleeps.
int lua_cc_call(lua_State* L) {
  auto* e = compute_entry(client_handle_id(L, 1));
  if (!e) return client_push_closed(L);
  std::string name;   // empty for a pid
  uint64_t pid = client_arg_target(L, 2, name);
  uint64_t raw = client_arg_u64(L, 3);
  size_t mlen = 0; const char* m = luaL_optlstring(L, 4, "", &mlen);
  if (mlen > ces::CES_L2_CALL_MAX_MEMO) return client_push_err(L, ces::CES_ERROR_BAD_INPUT);
  ces::Bytes memo(reinterpret_cast<const uint8_t*>(m),
                  reinterpret_cast<const uint8_t*>(m) + mlen);
  ces::CesComputeClient* cc = e->cc.get();
  return client_call(L, g_compute_clients, [cc, pid, name = std::move(name), raw,
                                            memo = std::move(memo)]() -> OffloadDeliver {
    ces::Bytes reply;
    uint8_t rc = name.empty() ? cc->call(pid, raw, memo, reply)
                              : cc->callByName(name, raw, memo, reply);
    if (rc != ces::CES_OK)
      return [rc](lua_State* L) { return client_push_err(L, rc); };
    return [reply](lua_State* L) -> int {
      lua_pushlstring(L, reinterpret_cast<const char*>(reply.data()), reply.size());
      return 1;
    };
  });
}

int lua_cc_close(lua_State* L) {
  uint64_t id = client_handle_id(L, 1);
  auto it = g_compute_clients.find(id);
  if (it == g_compute_clients.end()) return 0;
  if (it->second.inflight) {   // hang up, and close when the verb ends
    it->second.closePending = true;
    if (it->second.ch) it->second.ch->cancel();
    return 0;
  }
  client_close(g_compute_clients, id);
  return 0;
}

void push_compute_handle(lua_State* L, uint64_t id) {
  lua_newtable(L);
  lua_pushnumber(L, static_cast<lua_Number>(id)); lua_setfield(L, -2, "id");
  lua_pushcfunction(L, guarded<lua_cc_launch>);    lua_setfield(L, -2, "launch");
  lua_pushcfunction(L, guarded<lua_cc_kill>);      lua_setfield(L, -2, "kill");
  lua_pushcfunction(L, guarded<lua_cc_stat>);      lua_setfield(L, -2, "stat");
  lua_pushcfunction(L, guarded<lua_cc_list>);      lua_setfield(L, -2, "list");
  lua_pushcfunction(L, guarded<lua_cc_instances>); lua_setfield(L, -2, "instances");
  lua_pushcfunction(L, guarded<lua_cc_resolve>);   lua_setfield(L, -2, "resolve");
  lua_pushcfunction(L, guarded<lua_cc_call>);      lua_setfield(L, -2, "call");
  lua_pushcfunction(L, guarded<lua_cc_close>);     lua_setfield(L, -2, "close");
}

int lua_ces_compute_client(lua_State* L) {
  std::string addr; const uint8_t* pk = nullptr; uint8_t pkbuf[32];
  if (!client_read_dial_args(L, addr, &pk, pkbuf)) return 2;
  return client_dial(L, addr, pk, "/ces/compute/1",
    [](lua_State* L, std::unique_ptr<ces::CesPlexChannel> ch) -> int {
      auto cc = std::make_unique<ces::CesComputeClient>();
      cc->attach(*ch);
      uint64_t id = g_client_next_id++;
      auto& e = g_compute_clients[id];
      e.ch = std::move(ch);
      e.cc = std::move(cc);
      push_compute_handle(L, id);
      return 1;
    });
}

// ---- ces.think_client verbs ----

// h:think(prompt [, file]) -> reply, charged, append_error | nil, rc, partial.
// Blocks the calling coroutine until the full reply is in (the reply streams
// on the wire; this API returns it whole). The program's own account pays.
// `file` is a conversation file on that server (see ces.think).
int lua_tc_think(lua_State* L) {
  auto it = g_think_clients.find(client_handle_id(L, 1));
  if (it == g_think_clients.end()) return client_push_closed(L);
  size_t plen = 0; const char* p = luaL_checklstring(L, 2, &plen);
  size_t flen = 0; const char* f = luaL_optlstring(L, 3, "", &flen);
  if (plen == 0) {
    lua_pushnil(L); lua_pushstring(L, "prompt must not be empty"); return 2;
  }
  ces::CesThinkClient* tc = it->second.tc.get();
  return client_call(L, g_think_clients, [tc, prompt = std::string(p, plen),
                                          file = std::string(f, flen)]()
                         -> OffloadDeliver {
    std::string reply;
    uint64_t charged = 0;
    uint8_t appendError = ces::CES_OK;
    uint8_t rc = tc->think(prompt, nullptr, reply, charged, file, &appendError);
    if (rc != ces::CES_OK)
      return [rc, reply](lua_State* L) -> int {
        lua_pushnil(L);
        lua_pushinteger(L, rc);
        lua_pushlstring(L, reply.data(), reply.size());
        return 3;
      };
    return [reply, charged, appendError](lua_State* L) -> int {
      lua_pushlstring(L, reply.data(), reply.size());
      lua_pushnumber(L, static_cast<lua_Number>(charged));
      lua_pushinteger(L, appendError);
      return 3;
    };
  });
}

int lua_tc_close(lua_State* L) {
  uint64_t id = client_handle_id(L, 1);
  auto it = g_think_clients.find(id);
  if (it == g_think_clients.end()) return 0;
  if (it->second.inflight) { it->second.closePending = true; return 0; }  // defer
  client_close(g_think_clients, id);
  return 0;
}

void push_think_handle(lua_State* L, uint64_t id) {
  lua_newtable(L);
  lua_pushnumber(L, static_cast<lua_Number>(id)); lua_setfield(L, -2, "id");
  lua_pushcfunction(L, guarded<lua_tc_think>); lua_setfield(L, -2, "think");
  lua_pushcfunction(L, guarded<lua_tc_close>); lua_setfield(L, -2, "close");
}

// ces.think_client(addr [, server_pubkey]) -> handle | nil, err. A client of a
// server's /ces/think/1, as the program's own identity.
int lua_ces_think_client(lua_State* L) {
  std::string addr; const uint8_t* pk = nullptr; uint8_t pkbuf[32];
  if (!client_read_dial_args(L, addr, &pk, pkbuf)) return 2;
  return client_dial(L, addr, pk, "/ces/think/1",
    [](lua_State* L, std::unique_ptr<ces::CesPlexChannel> ch) -> int {
      auto tc = std::make_unique<ces::CesThinkClient>();
      tc->attach(*ch);
      uint64_t id = g_client_next_id++;
      auto& e = g_think_clients[id];
      e.ch = std::move(ch);
      e.tc = std::move(tc);
      push_think_handle(L, id);
      return 1;
    });
}

// ces.err: the name of each CES error code, as errorString gives it with no
// "CES_" and "ERROR_", and its code.
void install_ces_err_table(lua_State* L) {
  lua_newtable(L);
  for (int code = 0; code <= ces::CES_ERROR_LAST; ++code) {
    std::string name = ces::errorString(static_cast<uint8_t>(code));
    for (const std::string prefix : {"CES_", "ERROR_"})
      if (name.rfind(prefix, 0) == 0) name.erase(0, prefix.size());
    lua_pushinteger(L, code);
    lua_setfield(L, -2, name.c_str());
  }
  lua_setfield(L, -2, "err");   // ces.err = {...}  (ces table is at -2)
}

// The fetch of ces.load. Blocks, also in a task, and returns the compiled
// file or nil and the reason.
int lua_ces_load_fetch(lua_State* L) {
  size_t n = 0;
  const char* p = luaL_checklstring(L, 1, &n);
  const std::string path(p, n);
  auto fail = [L](const std::string& why) {
    lua_pushnil(L);
    lua_pushlstring(L, why.data(), why.size());
    return 2;
  };
  if (!ces::isLoadablePath(path)) return fail("not a path of a loadable: " + path);
  std::vector<uint8_t> args;
  put_u16(args, static_cast<uint16_t>(n));
  args.insert(args.end(), path.begin(), path.end());
  Frame reply;
  uint16_t corr = send_api_call(METHOD_LOAD, args);
  if (corr == 0 || !wait_for_reply(corr, reply) || reply.body.empty())
    return fail("no reply from the server for " + path);
  if (reply.body[0] == STATUS_NOT_FOUND) return fail("no loadable " + path);
  if (reply.body[0] == STATUS_TOO_BIG)
    return fail(path + " is bigger than " + std::to_string(ces::kLoadableMaxBytes) + " bytes");
  if (reply.body[0] != STATUS_OK) return fail("the server cannot read " + path);
  const char* src = reinterpret_cast<const char*>(reply.body.data() + 1);
  const size_t len = reply.body.size() - 1;
  if (len > 0 && static_cast<unsigned char>(src[0]) == 0x1b)
    return fail(path + " is bytecode, not Lua text");
  const std::string chunk = "=" + path;
  if (luaL_loadbufferx(L, src, len, chunk.c_str(), "t") != 0) {
    lua_pushnil(L);
    lua_insert(L, -2);                           // nil, then the compile error
    return 2;
  }
  return 1;
}

// For ces.load: the task that calls, as a value that Lua can compare, and true when
// it can wait.
int lua_ces_load_task(lua_State* L) {
  lua_pushlightuserdata(L, L);
  lua_pushboolean(L, io_yieldable(L));
  return 2;
}

// ces.load(path) runs a loadable once and returns its value, or true for nil.
static const char kLoadLua[] =
  "local fetch, done, loading, task, chan = ...\n"
  "local error, pcall, type, tostring = error, pcall, type, tostring\n"
  "local by = {}\n"   // path -> the task that loads it, and a channel that closes at the end
  "return function(path)\n"
  "  if type(path) ~= 'string' then error('ces.load: the path is not a string', 2) end\n"
  "  local v, me, waits = done[path], task()\n"
  // Another task loads the file now, so wait for its value. The limit is there because
  // two files that load each other in two tasks never end.
  "  while v == loading and waits and by[path].task ~= me do\n"
  "    local l = by[path]\n"
  "    l.ended = l.ended or chan()\n"
  "    local _, why = l.ended:recv(10000)\n"
  "    if why == 'timeout' then break end\n"
  "    v = done[path]\n"
  "  end\n"
  "  if v == loading then error('ces.load: ' .. path .. ' is loading', 2) end\n"
  "  if v ~= nil then return v end\n"
  "  local l = {task = me}\n"
  "  done[path], by[path] = loading, l\n"
  "  local function finish(value)\n"
  "    done[path], by[path] = value, nil\n"
  "    if l.ended then l.ended:close() end\n"
  "  end\n"
  "  local got, fn, err = pcall(fetch, path)\n"
  "  if not (got and fn) then\n"
  "    finish(nil)\n"
  "    error('ces.load: ' .. tostring(got and err or fn), 2)\n"
  "  end\n"
  "  local ok, r = pcall(fn)\n"
  "  if not ok then finish(nil); error(r, 0) end\n"
  "  if r == nil then r = true end\n"
  "  finish(r)\n"
  "  return r\n"
  "end\n";

void install_ces_api(lua_State* L) {
  lua_newtable(L);
  if (luaL_loadbufferx(L, kLoadLua, sizeof kLoadLua - 1, "=ces.load", "t") != 0) {
    host_log(4, std::string("ces.load: ") + lua_err_str(L));
    lua_pop(L, 1);
  } else {
    lua_pushcfunction(L, guarded<lua_ces_load_fetch>);
    lua_newtable(L);                             // done: path -> what it returned
    lua_newtable(L);                             // the mark of a load in progress
    lua_pushcfunction(L, lua_ces_load_task);
    lua_pushcfunction(L, guarded<lua_chan_new>);
    lua_call(L, 5, 1);
    lua_setfield(L, -2, "load");
  }
  lua_pushcfunction(L, guarded<lua_ces_now>);           lua_setfield(L, -2, "now");
  lua_pushcfunction(L, guarded<lua_ces_sha256>);        lua_setfield(L, -2, "sha256");
  lua_pushcfunction(L, guarded<lua_ces_log>);           lua_setfield(L, -2, "log");
  lua_pushcfunction(L, guarded<lua_ces_sign>);          lua_setfield(L, -2, "sign");
  lua_pushcfunction(L, guarded<lua_ces_verify>);        lua_setfield(L, -2, "verify");
  lua_pushcfunction(L, guarded<lua_ces_server_verify>); lua_setfield(L, -2, "serverVerify");
  lua_pushcfunction(L, guarded<lua_ces_every>);         lua_setfield(L, -2, "every");
  lua_pushcfunction(L, guarded<lua_ces_cancel>);        lua_setfield(L, -2, "cancel");
  lua_pushcfunction(L, guarded<lua_ces_spawn>);         lua_setfield(L, -2, "spawn");
  lua_pushcfunction(L, guarded<lua_ces_on_error>);      lua_setfield(L, -2, "on_error");
  lua_pushcfunction(L, guarded<lua_ces_sleep>);         lua_setfield(L, -2, "sleep");
  lua_pushcfunction(L, guarded<lua_ces_exit>);          lua_setfield(L, -2, "exit");
  lua_pushcfunction(L, guarded<lua_chan_new>);          lua_setfield(L, -2, "chan");
  // ces.chan metatable, created once. It is locked, and the methods have their
  // own table, so a program cannot call __gc.
  luaL_newmetatable(L, kChanMT);
  lua_newtable(L);
  lua_pushcfunction(L, guarded<lua_chan_send>);  lua_setfield(L, -2, "send");
  lua_pushcfunction(L, guarded<lua_chan_recv>);  lua_setfield(L, -2, "recv");
  lua_pushcfunction(L, guarded<lua_chan_close>); lua_setfield(L, -2, "close");
  lua_setfield(L, -2, "__index");
  lua_pushcfunction(L, lua_chan_gc);             lua_setfield(L, -2, "__gc");
  lua_pushboolean(L, 0);                         lua_setfield(L, -2, "__metatable");
  lua_pop(L, 1);
  lua_pushcfunction(L, guarded<lua_ces_client_recv>);   lua_setfield(L, -2, "client_recv");
  lua_pushcfunction(L, guarded<lua_ces_client_send>);   lua_setfield(L, -2, "client_send");
  lua_pushcfunction(L, guarded<lua_ces_prog_prefix>);   lua_setfield(L, -2, "prog_prefix");
  lua_pushcfunction(L, guarded<lua_ces_owner_pubkey>);  lua_setfield(L, -2, "owner_pubkey");
  lua_pushcfunction(L, guarded<lua_ces_program_pubkey>);lua_setfield(L, -2, "program_pubkey");
  lua_pushcfunction(L, guarded<lua_ces_rpc_port>);      lua_setfield(L, -2, "rpc_port");
  lua_pushcfunction(L, guarded<lua_ces_start_time>);    lua_setfield(L, -2, "start_time");
  lua_pushcfunction(L, guarded<lua_ces_self>);          lua_setfield(L, -2, "self");
  if (g_is_service && !g_self_path.empty()) {
    // Pre-bound persistent KV handle for permanent Compute Services (ces.kv).
    push_store_handle(L, g_self_path.data(), g_self_path.size());
    lua_setfield(L, -2, "kv");
  }
  lua_pushcfunction(L, guarded<lua_ces_transfer>);      lua_setfield(L, -2, "transfer");
  lua_pushcfunction(L, guarded<lua_ces_random_bytes>);  lua_setfield(L, -2, "random_bytes");
  lua_pushcfunction(L, guarded<lua_ces_account_read>);  lua_setfield(L, -2, "account_read");
  lua_pushcfunction(L, guarded<lua_ces_keyname>);       lua_setfield(L, -2, "keyname");
  lua_pushcfunction(L, guarded<lua_ces_key_of>);        lua_setfield(L, -2, "key_of");
  lua_pushcfunction(L, guarded<lua_ces_peers>);         lua_setfield(L, -2, "peers");
  lua_pushcfunction(L, guarded<lua_ces_server_info>);   lua_setfield(L, -2, "server_info");
  // Peering CONTROL and the server's signature are operator-only: present solely
  // for privileged (/s/) programs. The supervisor enforces the same gate, so the
  // boundary holds even if the sandbox were bypassed.
  if (g_privileged) {
    lua_pushcfunction(L, guarded<lua_ces_server_sign>);     lua_setfield(L, -2, "serverSign");
    lua_pushcfunction(L, guarded<lua_ces_add_peer>);        lua_setfield(L, -2, "add_peer");
    lua_pushcfunction(L, guarded<lua_ces_remove_peer>);     lua_setfield(L, -2, "remove_peer");
    lua_pushcfunction(L, guarded<lua_ces_grief_peer>);      lua_setfield(L, -2, "grief_peer");
    lua_pushcfunction(L, guarded<lua_ces_ban_peer>);        lua_setfield(L, -2, "ban_peer");
    lua_pushcfunction(L, guarded<lua_ces_set_peer_target>); lua_setfield(L, -2, "set_peer_target");
    lua_pushcfunction(L, guarded<lua_ces_peer_target>);     lua_setfield(L, -2, "peer_target");
  }
  lua_pushcfunction(L, guarded<lua_ces_ping>);          lua_setfield(L, -2, "ping");
  lua_pushcfunction(L, guarded<lua_ces_peer_info>);     lua_setfield(L, -2, "peer_info");
  lua_pushcfunction(L, guarded<lua_ces_authentic_asset_create>);
  lua_setfield(L, -2, "authentic_asset_create");
  lua_pushcfunction(L, guarded<lua_ces_bucket_new>);    lua_setfield(L, -2, "bucket_new");
  lua_pushcfunction(L, guarded<lua_ces_file_create>);   lua_setfield(L, -2, "file_create");
  lua_pushcfunction(L, guarded<lua_ces_file_write>);    lua_setfield(L, -2, "file_write");
  lua_pushcfunction(L, guarded<lua_ces_file_read>);     lua_setfield(L, -2, "file_read");
  lua_pushcfunction(L, guarded<lua_ces_file_stat>);     lua_setfield(L, -2, "file_stat");
  lua_pushcfunction(L, guarded<lua_ces_file_deposit>);  lua_setfield(L, -2, "file_deposit");
  lua_pushcfunction(L, guarded<lua_ces_file_withdraw>); lua_setfield(L, -2, "file_withdraw");
  lua_pushcfunction(L, guarded<lua_ces_file_set_price>);lua_setfield(L, -2, "file_set_price");
  lua_pushcfunction(L, guarded<lua_ces_file_delete>);   lua_setfield(L, -2, "file_delete");
  lua_pushcfunction(L, guarded<lua_ces_file_append>);   lua_setfield(L, -2, "file_append");
  lua_pushcfunction(L, guarded<lua_ces_file_resize>);   lua_setfield(L, -2, "file_resize");
  lua_pushcfunction(L, guarded<lua_ces_store>);         lua_setfield(L, -2, "store");
  lua_pushcfunction(L, guarded<lua_ces_file_client>);   lua_setfield(L, -2, "file_client");
  lua_pushcfunction(L, guarded<lua_ces_compute_client>);lua_setfield(L, -2, "compute_client");
  lua_pushcfunction(L, guarded<lua_ces_think_client>); lua_setfield(L, -2, "think_client");
  lua_pushcfunction(L, guarded<lua_ces_think>);        lua_setfield(L, -2, "think");
  lua_pushcfunction(L, guarded<lua_ces_remote_account_read>);
  lua_setfield(L, -2, "remote_account_read");
  lua_pushcfunction(L, guarded<lua_ces_remote_transfer>);
  lua_setfield(L, -2, "remote_transfer");
  lua_pushcfunction(L, guarded<lua_ces_remote_cross_transfer>);
  lua_setfield(L, -2, "remote_cross_transfer");
  lua_pushcfunction(L, guarded<lua_ces_cross_transfer>);
  lua_setfield(L, -2, "cross_transfer");
  if (g_privileged) {
    lua_pushcfunction(L, guarded<lua_ces_request_funds>);
    lua_setfield(L, -2, "request_funds");
  }

  // ces.conn — the UNIFIED connection API: one listener + run loop + conn shape
  // over BOTH transports (relay /ces/lua/1, server-relayed; direct /ces/luarpc/1
  // on this instance's own port). connect() dials out the direct transport.
  // Inbound conns from either fan into one set of callbacks; tell them apart, if
  // you must, by conn.source (0 = relay, 1 = direct).
  lua_newtable(L);
  lua_pushcfunction(L, guarded<lua_ces_conn_set_listener>);
  lua_setfield(L, -2, "set_listener");
  lua_pushcfunction(L, guarded<lua_ces_run>);
  lua_setfield(L, -2, "run");
  lua_pushcfunction(L, guarded<lua_ces_conn_connect>);
  lua_setfield(L, -2, "connect");
  lua_setfield(L, -2, "conn");

  // ces.gossip — flood/route messaging over the server mesh. send(msg, budget
  // [, dest]) originates a flood; inbound is delivered by calling the program's
  // global on_gossip(msg, {sender,msgid,dest}) if it defined one. A node
  // delivers its own originated gossip to its own programs too, so local
  // extensions stay in step with the swarm. `sender` is the last hop, not the
  // writer: a program that must know the writer looks for a signature in the message.
  lua_newtable(L);
  lua_pushcfunction(L, guarded<lua_ces_gossip_send>);
  lua_setfield(L, -2, "send");
  lua_setfield(L, -2, "gossip");

#ifdef CES_MAIL
  // ces.mail.send{to=, subject=, body=, attach=} - one-way outbound email via
  // the server's relay (builtin:mail). Charged (burned) from the program's own
  // account per encoded MB. Present only in a --mail build.
  lua_newtable(L);
  lua_pushcfunction(L, guarded<lua_ces_mail_send>);
  lua_setfield(L, -2, "send");
  lua_setfield(L, -2, "mail");
#endif  // CES_MAIL

  // ces.peer.send(peer_pubkey, service, bytes) fires a targeted, free message
  // over the /ces/peer/1 mesh to a peer server's same-service extension;
  // ces.peer.listen(service, fn) registers fn(from_pubkey, bytes) for inbound.
  if (g_privileged) {
    lua_newtable(L);
    lua_pushcfunction(L, guarded<lua_ces_peer_send>);
    lua_setfield(L, -2, "send");
    lua_pushcfunction(L, guarded<lua_ces_peer_listen>);
    lua_setfield(L, -2, "listen");
    lua_setfield(L, -2, "peer");
  }

  // Direct-transport live-conn registry (the relay's is created lazily in
  // set_listener).
  lua_newtable(L);
  lua_setfield(L, LUA_REGISTRYINDEX, kRegLuaRpcConns);

  // ces.run() — the unified event loop (ces.conn.run aliases it).
  lua_pushcfunction(L, guarded<lua_ces_run>);
  lua_setfield(L, -2, "run");

  // ces.err — error names → codes.
  install_ces_err_table(L);

  // ces.extension_admin — a callable table: ces.extension_admin{...} registers
  // the admin contract (via __call); ces.extension_admin.disable_self() turns
  // this instance off; ces.extension_admin.save_config(text) persists the
  // extension's /s/<name>.conf (panel config forms apply live + save through
  // one update).
  lua_newtable(L);
  lua_pushcfunction(L, guarded<lua_ces_extension_admin_disable_self>);
  lua_setfield(L, -2, "disable_self");
  lua_pushcfunction(L, guarded<lua_ces_extension_admin_save_config>);
  lua_setfield(L, -2, "save_config");
  lua_newtable(L);                                  // metatable
  lua_pushcfunction(L, guarded<lua_ces_extension_admin>);
  lua_setfield(L, -2, "__call");
  lua_setmetatable(L, -2);
  lua_setfield(L, -2, "extension_admin");

#ifdef CES_HYLE
  // ces.hyle.solo - extension-only API hosting an in-process solo hyle node (only
  // when built with --hyle). Privileged (/s/) programs only: an extension is by
  // definition a privileged L2 compute program, so the whole surface is gated.
  if (g_privileged) install_ces_hyle_api(L);
#endif

  lua_setglobal(L, "ces");
}

// `cesluajitd --manifest <file>`: harvest a program's CES_MANIFEST WITHOUT
// running it as a service. Loads the file in a no-op sandbox — a stub `ces` whose
// every index/call yields itself, so ces.run()/ces.transfer()/... do nothing —
// runs it under a tight instruction budget, then reads the static CES_MANIFEST
// global. CES_MANIFEST is the program's first statement, so it's set even if
// later code aborts. No source-text parsing: the real Lua loader evaluates the
// actual table. Prints name/version/description on three lines.
void probe_budget_hook(lua_State* L, lua_Debug*) {
  luaL_error(L, "manifest probe budget exceeded");
}
int probe_manifest(const char* path) {
  std::FILE* fp = std::fopen(path, "rb");
  if (!fp) return 1;
  std::string src;
  char rbuf[4096];
  size_t n;
  while ((n = std::fread(rbuf, 1, sizeof(rbuf), fp)) > 0) src.append(rbuf, n);
  std::fclose(fp);
  if (!src.empty() && static_cast<unsigned char>(src[0]) == 0x1b) return 1;  // no bytecode

  lua_State* L = luaL_newstate();
  if (!L) return 1;
  load_safe_libs(L);
  luaL_dostring(L,                                  // universal no-op `ces` stub
    "local s; s = setmetatable({}, {__index=function() return s end,"
    " __call=function() return s end}); ces = s");
  lua_sethook(L, probe_budget_hook, LUA_MASKCOUNT, 2000000);

  std::string name, version, desc;
  if (luaL_loadbufferx(L, src.data(), src.size(), "=probe", "t") == 0)
    lua_pcall(L, 0, 0, 0);                          // errors ignored; CES_MANIFEST set first
  lua_sethook(L, nullptr, 0, 0);
  rawget_global(L, "CES_MANIFEST");
  if (lua_istable(L, -1)) {
    int t = lua_gettop(L);
    name    = ext_str_field(L, t, "name");
    version = ext_str_field(L, t, "version");
    desc    = ext_str_field(L, t, "description");
  }
  lua_close(L);
  std::printf("%s\n%s\n%s\n", name.c_str(), version.c_str(), desc.c_str());
  return 0;
}

