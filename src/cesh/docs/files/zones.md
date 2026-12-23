---
title: Zones
summary: The path zones /h/ /f/ /p/ /c/ /k/ /s/ /m/, who can create files in each, and who can read them
order: 1
---

Each file path starts with a zone. A path in no zone fails with
`CES_ERROR_BAD_NAME`.

| Zone | Who can create a file there |
| --- | --- |
| `/h/<64-hex-pubkey>/...` | Only that key: it is the home of the key |
| `/f/<name>/...` | Only the key that owns the key name `<name>` (see [Key names](../names/keynames.md)) |
| `/p/...` | Anyone, first come first served on the exact path |
| `/c/<sha256>` | Nobody directly. `cesh file seal` moves a file there (see "Sealed files" below) |
| `/k/<64-hex-pubkey>/<label>` | Anyone who has a text that this key signed (see "Signed heads" below) |
| `/s/...` | Only the server itself (files of the operator) |
| `/m/<64-hex-pubkey>/...` | Only that key. Private: nobody reads it over the network, the owner included. The server reads it for that key's mail attachments and `think` conversations |

- With `cesh file put`, a bare name such as `notes.txt` becomes
  `/h/<signer>/notes.txt`.
- A path has at most 5 parts, and the zone is the first one. So a file in a
  home can be two directories deep: `/h/<key>/site/img/logo.png`. No part
  starts with a dot, the path does not end with `/` or `.sidecar.toml`, it has
  at most 512 bytes, and the key is in small letters. Each other path fails
  with `CES_ERROR_BAD_NAME`. For a deeper directory, give the files names such
  as `site/img-icons-mail.png`.
- In `/f/<name>/`, write an underscore for each space of the name, and none at
  its ends. The zone of "Ada Lovelace" is `/f/Ada_Lovelace/`. A new file at
  another form of the name fails with `CES_ERROR_BAD_NAME`.
- Files are public, but for the files in `/m/`. Anyone who knows the path of a
  file can read it. Only `/s/` has a list, but a path is not a secret: for
  example, the server shows everyone the path of a program that runs.
- A web gateway shows the public files that have no price to a browser. The
  pages of all people share one web address there. So a page in `/h/`, `/f/`
  or `/p/` runs no scripts and sends no forms, unless the operator of the
  gateway permits it. Pictures, styles, fonts, links, links to a new tab and
  links to a file such as `photos.zip` work.
- The owner is set when the file is made, and does not change. The files in
  `/f/<name>/` end when another key takes the name.

## Sealed files

`cesh file seal <path>` moves a finished file of yours to `/c/<sha256>`. The
SHA-256 of the content, in small letters, is the name. The credits of the file
go with it.

- A sealed file has no owner. Nobody can change it, delete it, set a price for
  it or take its credits, you included.
- The name shows the content. Each reader can check the SHA-256 of the bytes.
- A second seal of the same content adds its credits to the file that is there.
- Anyone can add credits with `cesh file deposit`. The file stays while its
  balance pays the rent.
- You can seal a file of at most 16 MiB. A key-value store or a file of another
  key does not go.

## Signed heads

A head is a short text (4096 bytes at most) at `/k/<64-hex-pubkey>/<label>`. The
key signed the text and a time in milliseconds, `seq_ms`. A head with a later
time replaces the one before, so a head can show the newest version of
something, for example the path of a sealed file. Anyone can send a head to the
server and pay for it, because the signature shows who wrote it. The label has
1 to 32 characters: small letters, digits, `-` and `_`, and a letter or a digit
at each end.

A program sends a head with `file_head_put` (see [cesh rpc](../rpc.md)). The key
signs the line `CESH1|<64-hex-pubkey>|<label>|<seq_ms>|<sha256 of the text>`. A
head with an earlier time than the stored one fails with
`CES_ERROR_STALE_HEAD`. A read gives a JSON object with the text in base64
(`payload_b64`), the time (`seq`) and the signature (`sig`).
