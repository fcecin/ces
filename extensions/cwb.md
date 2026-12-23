# cwb — the cwb application server

The server side of the cwb browser: a web server on a CesPlex channel with one
page, `GET /`, the directory of the cwb applications that are installed and
running here. It makes the page for each visitor from a list in memory. There
is no file with the page.

## Enable

```toml
[extension]
cwb = 1
```

Requires the compute feature (and `builtin:file`), like every extension.

## How applications register

The application dials the running instance of `/s/cwb.lua` and sends one line:

```
REGISTER|<name>|<source>|<description>|<port>
```

- `name`: at most 64 bytes. `description`: at most 240 bytes. Neither has a `|`.
- `source`: the path of the application, which must begin with `/s/`.
- `port`: the application's own rpc port (`ces.rpc_port()`).

The answer is `OK 1800` or `ERR <reason>`, and then the dial closes. The trust
check is the key of the dial. It must be the program key of a running instance
of `source` that has this port, and only the operator can put a program into
`/s/`.

An entry lives for 30 minutes. An application registers at its start and again
in each few minutes. A dead one goes from the page by itself. An application
that starts before `cwb` gets in at its next try.

User programs on `/h/` or `/f/` are reachable directly, and are not listed.

See `extensions/vellum.lua` for the reference registrant.
