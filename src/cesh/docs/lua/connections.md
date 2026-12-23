---
title: Connections
summary: ces.conn: people, programs and web pages that dial the program, terminal bytes, and dials from one program to another
order: 4
---

A person dials a program with `cesh dial <pid>`, or with a window of a
site, and uses it as a terminal. Another program can dial it too. Each dial
is a connection. A pid is good for one run only. A service has a name that
lasts, and `cesh dial` takes it too (see [Compute](../compute.md)).

```lua
ces.conn.set_listener({
  hello = "\27[2J\27[Hhello\r\n",
  on_open = function(conn) conn:write("you are " .. conn.id .. "\r\n") end,
  on_data = function(conn, data) conn:write(data) end,
  on_close = function(conn) end,
})
ces.run()
```

- `ces.conn.set_listener(t)` lets people dial the program.
  `ces.conn.set_listener(nil)` stops new dials. The connections that are
  open stay, but no callback runs for them. What they send is lost, and
  `conn:write` tells when the other side is gone.
- `t.hello` is the first text that each connection gets. Keep it small
  (less than 1 KB), and write a bigger first screen in `on_open`.
- A script talks to a program with `cesh dial <pid> --line <text>`. It
  sends one line, and prints the first line that comes after `hello`. So a
  program for scripts greets in `hello`, and writes nothing in `on_open`.
- `on_open(conn)` runs for a new connection. `on_data(conn, data)` gets the
  bytes that the other side sends. `on_close(conn)` runs one time when the
  connection ends, also after `conn:close()`. Each callback runs as a task,
  and the callbacks of one connection run in order.
- A connection with no bytes for a minute ends. A `cesh dial` keeps its
  connection open as long as its input is open.
- `cesh dial` exits with 0 when the program closes the connection or calls
  `ces.exit()`. When an error or missing credits end the program, when the
  server is gone, or when nothing comes for a minute after the end of the
  input, it says so and exits with 1. So a program for scripts calls
  `conn:close()` after the last bytes of its answer.
- `conn:write(s)` sends bytes. It returns true, or nil and an error. What the
  other side does not take yet waits. When too much waits, the connection
  ends. `conn:close()` ends the connection.
- When the other side is gone, `conn:write` gives `nil, "closed"`. A callback
  that sends in a loop must look at that, because `on_close` runs only after
  this callback ends.
- `conn.id` is a number that no other connection of the program has.
  `conn.pubkey` is the key of the side that dialed (32 raw bytes), so the
  program knows who it talks to.

## Greet by name

```lua
local function hex(s)
  return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

ces.conn.set_listener({
  on_open = function(conn)
    local name = ces.keyname(conn.pubkey)
    conn:write("hello " .. (name or hex(conn.pubkey):sub(1, 8)) .. "\r\n")
  end,
  on_data = function(conn, data) conn:write("you said " .. data) end,
})

ces.run()
```

`ces.keyname(key)` is the key name of that key on this server, or nil (see
[Keys and server facts](info.md)).

## Terminal codes

The program and the side that dials agree on what the bytes mean. On a
terminal (`cesh dial`), they are text and the escape codes of a terminal
(ECMA-48, as xterm reads them): `ESC[<row>;<col>H` moves the cursor,
`ESC[2J` clears the screen, and `ESC[1;33m` sets bold yellow. In Lua, ESC
is `"\27"`.

- With `cesh dial`, the terminal sends a line at Enter, and the program
  gets it with `"\n"` at its end.
- With `cesh dial --raw`, each key comes at once as the bytes that the
  terminal sends: a letter as itself, Enter as `"\r"`, and the arrow keys
  as `ESC[A`, `ESC[B`, `ESC[C` and `ESC[D` (up, down, right, left).
- One `on_data` can carry several keys, or a part of one.
- A program that moves things on its own clock, such as a game, uses
  `ces.every(ms, fn)`.
- A window of character cells, with colors and the mouse, is VS1 (see
  [Loadables](loadables.md)).

## A web page that dials the program

A web gateway relays a WebSocket of a page to the program, for example from
`wss://<gateway>/service/<name>/`. For the program it is a connection like each
other one, and `conn.pubkey` is the key of the gateway.

- Each message is a frame, in both directions: 4 bytes with its length, the
  highest byte first, and then the message. A message has at most 65536 bytes.
- The first frame that the program gets is the request of the page: the line
  `GET /path HTTP/1.1` and a few of its headers, such as `Host`.
- A frame does not say if it is text. A message of the program that is valid
  UTF-8 with no zero byte arrives in the page as a string, and each other one
  as bytes. So a page that reads bytes asks for them with the word `binary`.
  Then each message arrives as bytes.

```js
const ws = new WebSocket("wss://<gateway>/service/<name>/", "binary");
ws.binaryType = "arraybuffer";
ws.onmessage = (e) => draw(new Uint8Array(e.data));
```

## Dial another program

`ces.conn.connect(addr, key [, timeout_ms])` dials another program, on
this server or on another one. `addr` is `host:port` of that program's own
rpc port, and `key` is that program's key (`ces.program_pubkey()` there).
`compute_client:stat(pid)` gives both (see [Other servers](servers.md)), and so
does `compute_client:resolve(name)` for a `dedicated` service that runs.
It returns a connection, or nil and an error. The replies come to the
program's own `on_data`, so the program needs a listener. The key of the
program pays on the other program's server for the connection, so it needs
credit there. With none, the connection ends at once. A
[service](services.md) that dials needs the tier `dedicated`, and so does a
service that is dialed this way.

```lua
-- Dials another program of this server and sends it a line: memo is its pid.
local replies = {}       -- a channel for each dial, because calls run at the same time
ces.conn.set_listener({
  on_data = function(conn, data)                          -- dials out land here too
    if replies[conn.id] then replies[conn.id]:send(data) end
  end,
})

function on_l2call(memo)
  local pid = tonumber(memo)
  if not pid then return "give the pid of a program" end
  local info = ces.server_info()
  local host = info.server_name:match("^(.*):%d+$")
  local cc, err = ces.compute_client(host .. ":" .. info.rpc_port)
  if not cc then return "no compute: " .. tostring(err) end
  local st, e = cc:stat(pid)
  cc:close()
  if not st then return "no program " .. memo .. ": error " .. tostring(e) end
  local conn, why = ces.conn.connect(host .. ":" .. st.rpc_port, st.program_pubkey)
  if not conn then return "cannot dial: " .. why end
  local answer = ces.chan()
  replies[conn.id] = answer
  conn:write("hi\n")
  local reply = answer:recv(3000)
  replies[conn.id] = nil
  conn:close()
  return reply or "no reply in 3 s"
end

ces.run()
```
