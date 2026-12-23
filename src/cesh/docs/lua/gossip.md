---
title: Gossip
summary: ces.gossip.send and on_gossip, short messages to the programs of many servers, and how to sign them
order: 10
---

A gossip is a short message that goes from server to server, over their
peers. Each program that runs on a server on the way gets it. The command
`cesh gossip` sends one too.

| Call | What it does |
| --- | --- |
| `ces.gossip.send(msg, budget [, dest])` | Sends `msg`, at most 1024 bytes. Returns nothing |
| `function on_gossip(msg, info)` | A global function of your program. It runs as a task for each message |

- The program's balance pays `budget`, in raw. The server takes the fee of a
  transfer from it and gives the rest to some of its peers. They do the
  same, so a larger budget reaches more servers. What goes to no peer comes
  back. With a budget of 0 or below that fee, or with too few credits, nothing
  goes out and nothing is paid. `ces.server_info().fee_tx` always covers the fee.
- With no `dest`, the message goes to all. `dest` can be the key of a server
  or of a program that runs (32 raw bytes). The message then ends at the
  server that has it, and that key gets the rest of the budget there. The
  programs on the way get the message too.
- `info.sender` is the key that brought the message to this server. That is
  this server itself, one of its peers, or a person who sent it from here.
- `info.msgid` is the id of the message. `info.dest` is its `dest`, or 32
  zero bytes.
- A program that does not run gets nothing. A gossip does not wake a service.

## Sign your messages

`info` does not say who wrote a message, because the server cannot check it.
`info.sender` is only the last one on the way. Anybody can send any text. So sign
a message that others must trust, and check the signature before you use one.

This program is a shop. It tells a new price to the programs of all servers:

```lua
function on_l2call(memo, info)
  if info.payer ~= ces.owner_pubkey() then return "only the owner sets the price" end
  if not memo:match("^%d+$") then return "the price is a number" end
  local text = string.format("price %.0f %s", ces.now(), memo)
  ces.gossip.send(ces.sign(text) .. text, 1000000)      -- 0.01 credit
  return "sent"
end

ces.run()
```

This one is a partner. It takes a price only from the shop. The key is the
program key of the shop, which `cesh compute stat <pid>` shows:

```lua
local function unhex(h)
  return (h:gsub("..", function(x) return string.char(tonumber(x, 16)) end))
end
local SHOP = unhex("<program key of the shop>")
local price, newest = "no price yet", 0

function on_gossip(msg)
  local sig, text = msg:sub(1, 65), msg:sub(66)
  if not ces.verify(SHOP, text, sig) then return end    -- the shop did not write it
  local time, value = text:match("^price (%d+) (%d+)$")
  time = tonumber(time)
  -- Anybody can send an old message again. Take only a newer one, of the last minute.
  if not time or time <= newest or ces.now() - time > 60000000 then return end
  price, newest = value, time
end

function on_l2call() return price end

ces.run()
```

- A signature proves who wrote the text. It does not prove when. So the shop
  signs the time too, and the partner looks at it.
- See [Signatures and randomness](crypto.md) for what is safe to sign.
