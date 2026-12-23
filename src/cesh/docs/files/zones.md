---
title: Zones
summary: The path zones /h/ /f/ /p/ /s/ /m/, who can create files in each, and who can read them
order: 1
---

Each file path starts with a zone. A path in no zone fails with
`CES_ERROR_BAD_NAME`.

| Zone | Who can create a file there |
| --- | --- |
| `/h/<64-hex-pubkey>/...` | Only that key: it is the home of the key |
| `/f/<name>/...` | Only the key that owns the key name `<name>` (see [Key names](../names/keynames.md)) |
| `/p/...` | Anyone, first come first served on the exact path. `/p/cas/` and `/p/key/` are reserved: a create there fails |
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
- Files are public. Anyone who knows the path of a file in `/h/`, `/f/`,
  `/p/` or `/s/` can read it. Only `/s/` has a list, but a path is not a
  secret: for example, the server shows everyone the path of a program that
  runs. Only `/m/` is private.
- A web gateway shows the public files that have no price to a browser. The
  pages of all people share one web address there. So a page in `/h/`, `/f/`
  or `/p/` runs no scripts and sends no forms, unless the operator of the
  gateway permits it. Pictures, styles, fonts, links, links to a new tab and
  links to a file such as `photos.zip` work.
- The owner is set when the file is made, and does not change. The files in
  `/f/<name>/` end when another key takes the name.
