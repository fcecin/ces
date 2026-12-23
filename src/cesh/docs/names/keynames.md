---
title: Key names
summary: Register a name for your key, resolve a name to a key, and the /f/<name>/ file zone
order: 1
---

A key name is a name of up to 32 bytes that a key gives to itself. Each name
belongs to one key, and each key has at most one name.

| Command | What it does | Cost |
| --- | --- | --- |
| `cesh keyname register <name>` | Give the actor key that name | Signed, paid |
| `cesh keyname clear` | Remove the actor key's name | Signed |
| `cesh keyname query <key>` | The name of a key | Free |
| `cesh keyname resolve <name>` | The key of a name | Free |
| `cesh keyname sresolve <name>` | The same, signed by the server | Signed, paid |

- The free answers have no signature, so somebody on the network path can
  change them. To pay a name, give the name to `cesh transfer`. It takes the
  signed answer, and only the server that signed it takes the payment.
- cesh checks the answer of `sresolve` with the key that the server gives when
  cesh connects, and nobody signs that key. When you know the key of the
  server, give it with `--server-key`. Only then is the answer a proof.
- Spaces and underscores are the same: "Ada Lovelace" and "Ada_Lovelace"
  are one name.
- The key's account pays a daily rent for the name. If the account cannot
  pay, the name is free again.
- The owner of a name owns the file zone `/f/<name>/`. In the path, write an
  underscore for each space: `/f/Ada_Lovelace/`. When you give up a name
  and another key takes it, your files and services in that zone end, with
  their data. The credits in them go back to you.
- A name taken by another key gives `CES_ERROR_KEYNAME_TAKEN`.
- The name is in the address of your services: `tips@olga` is the service
  `tips` of `olga` (see [Compute](../compute.md)).
- A Lua program uses `ces.keyname(key)` and `ces.key_of(name)` (see
  [Keys and server facts](../lua/info.md)).
