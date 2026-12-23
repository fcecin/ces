---
title: Aliases
summary: An alias is a 1 KB memory cell bound to an account, with an owner and one editor
order: 2
---

An alias is a cell of 1024 bytes that belongs to an account. The server gives
it a number. The owner pays its rent. The owner can grant one editor, who can
change the content. The rent is 16 times the account fee, and each write costs
one day of it.

Grant an editor only on an alias that holds data. On an alias with a hook or a
program, the content decides what runs and how much gas it can take. An editor
there can spend the credits of the owner.

| Command | What it does |
| --- | --- |
| `cesh alias write <offset> ...` | Write bytes into the alias (signed). The first write makes it |
| `cesh alias read <id> [offset] [length]` | Read a range of bytes (free) |
| `cesh alias rm` | Delete the alias of this account |
| `cesh alias run ...` | Run the program in an alias |

Use `cesh man alias write` (and the others) for the arguments.

## The bytes of an alias

| Offset | What is there | Who can write it |
| --- | --- | --- |
| 0 | The owner, 8 bytes | Nobody. A write there gives `CES_ERROR_BAD_INPUT` |
| 8 | The editor: the first 8 bytes of a public key, or zeros for no editor | The owner |
| 16 | The type of the content, 2 bytes: `0000` for raw bytes, `0100` for a text | The owner |
| 18 | The content, up to 1002 bytes | The owner and the editor |

The other types start programs. Do not write them by accident.

Keep a text in your alias, and read it:

```
cesh alias write 16 --hexcontent 0100
cesh alias write 18 --content "open from 9 to 5"
cesh -q alias read <id> 18 16
```

A write prints the number of the alias, `<id>`. It changes only the bytes that it
gives, so the end of a longer old text stays. Everybody can read an alias.
