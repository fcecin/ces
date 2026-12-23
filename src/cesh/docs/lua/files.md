---
title: Files
summary: ces.file_* on this server: make, read, write and pay files as the program's owner, with a guest book example
order: 5
---

The `ces.file_*` calls work on files of the server that runs the program.
The program acts as the owner of its source file: it makes, reads and
writes files as that key, in the zones where that key can make files (see
[Zones](../files/zones.md)). The program's balance pays the fee of each
call, the reads and every deposit. The balance of the file that you write
pays the write fee.

- A path is a full path, such as `/h/<owner hex>/notes.txt`. A bare name
  fails with `CES_ERROR_BAD_NAME`.
- A file has a size of 1 byte or more, and it has its own balance, which
  pays its rent and the writes to it (see [Rent](../files/rent.md)).
- One call reads or writes at most 1 MB (1048576 bytes).
- A read or a write must end inside the file, else it fails with
  `BAD_INPUT`. `ces.file_stat(path).size` is the size. To make a file longer,
  use `ces.file_append` or `ces.file_resize`.

| Call | Returns |
| --- | --- |
| `ces.file_create(path, size, price_per_kb, deposit)` | `true, file_balance`. A new file of `size` zero bytes, with `deposit` raw in its balance |
| `ces.file_write(path, offset, data)` | `true, file_balance` |
| `ces.file_append(path, data)` | `true, file_balance, new_size`. The data goes after the last byte |
| `ces.file_read(path, offset, length [, max_price_per_kb])` | The bytes. When the file costs more per KB, it fails with `ces.err.PRICE_TOO_HIGH` and costs nothing |
| `ces.file_stat(path)` | A table: `size`, `file_balance`, `price_per_kb`, `owner_pubkey`, `created_us`, `modified_us` |
| `ces.file_resize(path, size)` | `true, file_balance, new_size` |
| `ces.file_deposit(path, raw)` | `true, file_balance`. Anyone can pay into any file |
| `ces.file_withdraw(path, raw)` | `true, file_balance`. The credits go back to the program |
| `ces.file_set_price(path, price_per_kb)` | `true, new_price`. What a reader pays per KB |
| `ces.file_delete(path)` | `true, refunded`. The rest of the balance goes back to the program, or to its owner when the program deletes its own file |

Each call returns `nil, code` when it fails, for example
`ces.err.FILE_NOT_FOUND` or `ces.err.NOT_OWNER`.

## A guest book

```lua
local function hex(s)
  return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end
local book = "/h/" .. hex(ces.owner_pubkey()) .. "/guestbook.txt"

local function sign(name)
  local line = name .. "\n"
  if not ces.file_stat(book) then
    -- A file has at least 1 byte, so make it the size of the first line.
    local ok, err = ces.file_create(book, #line, 0, 100000000)  -- 1 credit
    if ok then return ces.file_write(book, 0, line) end
    if err ~= ces.err.FILE_EXISTS then return nil, err end      -- another call made it
  end
  return ces.file_append(book, line)
end

function on_l2call(memo)
  if memo == "read" then
    local st = ces.file_stat(book)
    if not st then return "nobody signed yet" end
    return ces.file_read(book, 0, st.size)
  end
  local ok, err = sign(memo)
  if not ok then return "could not sign: error " .. err end
  return "signed"
end

ces.run()
```

The owner reads the same file with `cesh file get guestbook.txt -`.

- A file made with a size of 1 and then appended starts with a zero byte.
  Make the file the size of its first data, and write that data.
- Keep credits in the balance of the file, with `ces.file_deposit`. With too
  few, a write fails, and later the server deletes the file.
- For many small records, the [key-value store](store.md) is simpler.
- For files on another server, use `ces.file_client` (see
  [Other servers](servers.md)). It acts as the program's own key, not as
  the owner.
