---
title: Key-value store
summary: ces.store(path): keys and values that stay after the program stops, where each key pays its own rent
order: 6
---

`ces.store(path)` gives a key-value store in a file of this server. The
program acts as its owner, as with [Files](files.md), so `path` is a full
path where the owner can make files. The values stay after the program
stops.

| Call | Returns |
| --- | --- |
| `local db = ces.store(path)` | A handle. It keeps no state: a new handle on the same path sees the same data |
| `db:create()` | `true`. Makes the store. When a store is at that path, it fails with `PATH_CONFLICT`. When a file is there, it fails with `FILE_EXISTS` |
| `db:put(key, value [, deposit])` | `true, key_balance, store_size`. `deposit` raw is added to the key's balance, also when the key is there already |
| `db:get(key)` | The value, or a single `nil` for a key that is not there. `nil, code` is an error |
| `db:stat(key)` | `{exists, size, balance, ttl_s, owner}` with no value bytes, or `{exists = false}` for a key that is not there. `nil, code` is an error |
| `db:erase(key)` | `true`, also for a key that is not there. The balance of the key is lost |
| `db:deposit(key, raw)` | The key's new balance, or `nil, code`. Anyone can pay for any key, but not in `/s/`, where keys pay no rent |
| `db:keys()` | An array of all the keys, up to 2 MB of names (about 30000 names of 64 bytes). For a larger store use `range` |
| `db:range(lo, hi [, max_bytes])` | `entries, next`. The keys from `lo` up to `hi`, in order, as `{key=, value=}`. `""` is the start or the end |

- A key has at most 256 bytes, and a value at most 1 MB.
- The server holds an open store in its memory. One store can take a quarter of
  that memory. Then a `put` fails with `STORE_FULL`. For more data, use more
  than one store.
- When the server needs room for other stores, it closes one that nobody uses. A
  restart of the server closes all of them. The next call loads the store again,
  and the program pays the read fee for each KB that the store has on the disk, and
  for 4 KB at least: `feeFileRead` in `cesh builtin-info file`. 1 MB costs about
  0.0001 credits. With too few credits the call fails with `INSUFFICIENT_BALANCE`.
  While a store is open, `get`, `stat`, `keys` and `range` are free.
- `ces.file_stat(path).size` is the bytes of the keys and values of an open
  store. For a closed one it is the bytes on the disk. They can have old values
  too, so this can be more.
- Each key has a balance of its own that pays its rent. Each day at 09:00 UTC
  the server takes the rent and deletes the keys that cannot pay it. Give each
  key that must stay a deposit, with `put` or `deposit`.
- A `put` always pays the rent until the next 09:00 UTC. When the key's balance
  and the `deposit` do not cover it, the program pays the rest, and it goes into
  the key's balance. So a key with no deposit lives until 09:00 UTC.
- The server deletes a store that has no key and no write for a day. Then each
  call on it fails with `FILE_NOT_FOUND`, until `create` makes it again. The
  store of a service (`ces.kv`) stays.
- Nobody can take a deposit back from a key. So do not give one with each
  `put` on the same key. Look at `ttl_s` first, and pay when the key has not
  much time left, as in the examples below.
- Each `put` pays a small write fee from the program's balance, for each KB of
  the value: `fee_file_write` in `ces.server_info()`. A `deposit` pays the same
  fee, because it writes the value again.
  A `deposit` that does not cover the rent that the key owes already fails with
  `INSUFFICIENT_BALANCE` and takes nothing.
- A `put` on a key that is there, and an `erase`, take the rent of the old value
  since the last sweep. The key's balance pays first, and then the program. When
  you delete the store (`ces.file_delete`), each key pays in the same way.
- `ttl_s` is the number of seconds that the key's balance pays for at the price
  of now. `size` is the bytes of the value, and `owner` is the key of the
  store's owner in hex.
- The price is the price of a file: it follows how full the server's store is.
  `ces.server_info()` gives it. Each byte pays `fee_file_rent * file_rent_bp /
  10000` raw a day. The bytes of a key are its name, its value and 16 more.
- In a service, `ces.kv` is the handle of its own store. Its `deposit` never
  takes the credits that the service needs for 24 hours of its own rent. It
  fails with `INSUFFICIENT_BALANCE` and takes nothing but the fee for a load.
- Every program can read a store that you make with `ces.store`. Only programs
  of its owner can read a store in `/m/`, and the store of a service (`ces.kv`).
- A server can have a moderator that looks for bad content. It can read each
  store that is not in `/m/`, also the store of a service, and it can send the
  text to a model on another computer. When it finds a bad entry, it erases that
  key, and the other keys stay. So give each text of a visitor a key of its own. A
  store that is bad only as a whole goes away: each call then fails with
  `FILE_NOT_FOUND`, and later the server deletes the store.
- `range` gives a part when the range is big: then `next` is the first key
  that it did not give. Call `range(next, hi)` again until `next` is `hi`.

## Keep a key

```lua
-- At each start and once a day, give each post with less than a week left
-- another 0.05 credit.
local function keep()
  local lo = ""
  repeat                           -- range gives a part: go on where it ends
    local posts, next = ces.kv:range(lo, "", 100000)
    if not posts then return end   -- an error: try again the next time
    for _, post in ipairs(posts) do
      local st = ces.kv:stat(post.key)   -- nil is an error, not a missing key
      if st and st.exists and st.ttl_s < 7 * 86400 then
        ces.kv:deposit(post.key, 5000000)
      end
    end
    lo = next
  until lo == ""
end
ces.spawn(keep)
ces.every(86400000, keep)
```

- A service sleeps after 10 minutes with no visitor, and its timers end then.
  So the timer alone is not enough: `ces.spawn(keep)` does the work each time
  that a visitor wakes the service.
- With no visitor for longer than a key lives, the key goes. Give such keys
  more credits, or let the service run all the time: `cesh compute service
  policy <service> --wake manual`, and then `cesh compute service start
  <service>`. After a restart of the server it starts again by itself, and
  pays 15 minutes of its slot again.

## Save when the service ends

A service can keep data in its variables, and write it one time at its end. Before
the server ends a service, it calls the global function `on_sleep()`.

```lua
local saved, err = ces.kv:get("visits")
if err then error("no data " .. err) end   -- do not go on with a wrong number
local visits = tonumber(saved or "0")

function on_l2call()
  visits = visits + 1
  return "visit " .. visits
end

function on_sleep()
  -- Each key pays its own rent. Give it 0.01 credit when it is new or has less
  -- than a week left.
  local st = ces.kv:stat("visits")
  local low = not (st and st.exists) or st.ttl_s < 7 * 86400
  ces.kv:put("visits", tostring(visits), low and 1000000 or 0)
end

ces.run()
```

- `on_sleep()` runs before the service sleeps, at `cesh compute service stop`, at
  `cesh compute service upgrade`, and when the server itself stops.
- It has 5 seconds. What it did not write by then is lost. The other tasks of
  the program go on while it waits for a `put`.
- It does not run after an error or a crash, when the credits are gone, or at
  `cesh compute kill` and `cesh compute service destroy`. So write at once what
  you cannot lose.
- It runs after `ces.run()` started. A program that still loads its data ends
  without it.
- A program that you start with `cesh compute launch` has no `on_sleep()`.

## High scores

```lua
local function hex(s)
  return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end
local path = "/h/" .. hex(ces.owner_pubkey()) .. "/scores.kv"

-- The server deletes a store that is empty for a day. So look at each call, and
-- make it when it is not there.
local function scores()
  local db = ces.store(path)
  if not ces.file_stat(path) then db:create() end
  return db
end

function on_l2call(memo)
  local db = scores()
  local name, score = memo:match("^set (%w+) (%d+)$")
  if name then
    -- Each key pays its own rent. Give it 0.01 credit when it is new or has
    -- less than a week left, and nothing at the other calls.
    local st = db:stat(name)
    local low = not (st and st.exists) or st.ttl_s < 7 * 86400
    local ok, err = db:put(name, score, low and 1000000 or 0)
    if not ok then return "error " .. err end
    return name .. " has " .. score
  end
  name = memo:match("^get (%w+)$")
  if name then
    local v, err = db:get(name)
    if err then return "error " .. err end
    return v or (name .. " has no score")
  end
  if memo == "all" then
    local out, lo = {}, ""
    repeat                         -- range gives a part; go on from where it ends
      local entries, hi = db:range(lo, "")
      if not entries then return "error " .. hi end
      for _, e in ipairs(entries) do out[#out + 1] = e.key .. "=" .. e.value end
      lo = hi
    until hi == ""
    return table.concat(out, " ")
  end
  return "commands: set <name> <score>, get <name>, all"
end

ces.run()
```

```
cesh compute call <pid> 0 --in "text:set ana 30"   # ana has 30
cesh compute call <pid> 0 --in "text:all"          # ana=30
```
