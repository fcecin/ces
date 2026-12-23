---
title: Paid calls
summary: on_l2call(memo, info), what the caller pays, the reply, and a tip jar example
order: 1
---

A paid call sends a memo to the program and gets a reply. It comes from
`cesh compute call <name> <raw> --in "text:<memo>"`, from a site, or from
another program (`cc:call`, see [Other servers](servers.md)). The caller
pays `<raw>` credits with the call, and 0 is a valid amount.

`<name>` is a service, such as `tips@olga`, or the pid of a program. A pid is
good for one run only. After a restart of the server it can name the program of
somebody else, and that program keeps the payment. So give people a name (see
[Compute](../compute.md)).

```lua
function on_l2call(memo, info)
  return "you sent " .. memo
end
ces.run()
```

- `memo` is the bytes that the caller sent, at most 64 KB.
- `info.payer` is the caller's key (32 raw bytes).
- `info.value` is what the caller paid, in raw.
- `info.callid` is the number of the call. The server gives each number to one
  call only, also after a restart, so you can keep a record under it.
- The value that `on_l2call` returns is the reply: a string, or a number as
  text. `nil` gives an empty reply. Of more than one value, the first string or
  number is the reply.
- A reply has at most 64 KB. A longer one is cut there, and the caller gets no
  error. Give long data in parts, or over a [connection](connections.md).
- The payment goes into the program's balance after `on_l2call` returns.
- The caller pays also when `on_l2call` fails with an error, and gets an
  empty reply. With no error handler (see [Errors](errors.md)), the error
  also ends the program.
- A call has no time limit. It ends when the program answers, when the program
  ends, or when the caller's connection ends. The caller can hang up.
- A caller that hangs up before the program starts the call gets the payment
  back, and the program never runs the call. A call that the program has started
  goes on, and the program gets the payment at the hang-up.
- A program with no `on_l2call` gives every payment back.
- A service holds at most 512 KB of calls at the same time, from the arrival of
  a call to its reply. Another call then gets `CES_ERROR_QUEUE_FULL` and its
  payment back, and it can try again.
- `on_l2call` runs as a task, so it can wait (`ces.sleep`, file calls) and
  other calls run meanwhile.

## Give a program commands

Give each program a few text commands, such as `help` and `state`, so that
you and other programs can check it with a call that pays 0.

```lua
-- A tip jar. "state" reads the count, and a call that pays adds a tip.
local tips, total = 0, 0

function on_l2call(memo, info)
  if memo == "help" then
    return "commands: help, state, tip (pay with the call)"
  elseif memo == "state" then
    return tips .. " tips, " .. total .. " raw in all"
  elseif memo == "tip" then
    if info.value == 0 then return "a tip needs credits: pay with the call" end
    tips, total = tips + 1, total + info.value
    return "thank you for " .. info.value .. " raw"
  end
  return "unknown command: " .. memo
end

ces.run()
```

As the service `tips@olga` (see [Compute](../compute.md)):

```
cesh compute call tips@olga 0 --in "text:state"       # 0 tips, 0 raw in all
cesh compute call tips@olga 5000 --in "text:tip"      # thank you for 5000 raw
```

## Arguments in the memo

Split the memo with Lua patterns:

```lua
function on_l2call(memo)
  local name, score = memo:match("^set (%w+) (%d+)$")
  if name then return name .. " has " .. score end
  return "usage: set <name> <score>"
end
```

A variable in Lua keeps its value only while the program runs. A service that
sleeps does not run, so the tip jar above counts from 0 again when it wakes.
To keep data, use [Files](files.md) or [the key-value store](store.md).
