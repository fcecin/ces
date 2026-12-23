---
title: Buckets
summary: ces.bucket_new, a cache in memory that keeps each entry for at least its time and then forgets it
order: 7
---

A bucket is a cache in the program's memory. It keeps an entry for at
least `ttl` seconds and at most two times `ttl`, and then forgets it. Use
it to remember something for a time, such as "this key already played this
hour", with no table that grows forever.

| Call | Returns |
| --- | --- |
| `ces.bucket_new(ttl_secs, max_entries, max_entry_bytes)` | A bucket, or `nil, error` |
| `b:put(key, value)` | `true`, or `false` when the bucket is full |
| `b:get(key)` | The value, or `nil` |

- `ttl_secs` is from 1 s to 30 days, `max_entries` up to 1000000, and
  `max_entry_bytes` up to 64 KB. The key and the value together must fit
  in `max_entry_bytes`.
- The program pays for `max_entries` × `max_entry_bytes` of memory while
  the bucket lives, also when it is empty. `cesh builtin-info compute` shows
  the price of one byte for one day as `feeBucketByteDay`. Ask only for what
  you need.
- All buckets of a program together can take as much memory as the server gives
  to one program, 256 MB as the default. Each entry counts there as two times
  `max_entry_bytes` + 128 bytes. Over that, `bucket_new` gives `nil, error`.
- A full bucket refuses new entries. It does not drop old ones.
- `get` and `put` wait for the server, and other calls run meanwhile. So two
  calls can both find that a key is not there. The example keeps them apart.
- The buckets end with the program. A [service](services.md) ends each time that
  it sleeps, so a visitor who waits for that gets the gift below again. There,
  keep the times in `ces.kv`.

## One gift per hour

```lua
-- One small gift per key per hour.
local given = ces.bucket_new(3600, 10000, 64)  -- 1 h, 10000 keys, 64 bytes each
local busy = {}                                -- the keys whose call runs now

local function gift(key)
  if given:get(key) then return "one gift an hour: come back later" end
  if not given:put(key, "1") then return "too many keys this hour" end
  local ok, err = ces.transfer(key, 1000000)   -- 0.01 credit
  if not ok then return "no gift: error " .. err end
  return "a gift of 0.01 credit"
end

function on_l2call(memo, info)
  local key = info.payer
  -- Without this, two calls of one key at the same time both get a gift.
  if busy[key] then return "one call at a time" end
  busy[key] = true
  local reply = gift(key)
  busy[key] = nil
  return reply
end

ces.run()
```
