# CES server extensions

This directory contains components written in Lua that can be installed and enabled in a CES server to extend its functionalities.

A server does not read this directory by default. Set `extensions_dir` in its config to the path of this directory. Then the Extensions tab of the web dashboard (`web_port`) lists the extensions, and you can install and enable them there.

To start an extension at each boot, copy its `.lua` file into the `s` directory of the file store (`<data_dir>/cesfilestore/s/` by default). Then add its name to the `[extension]` table of the config, or start `ces` with `--extension <name>`.

Extensions are privileged `builtin:compute` (L2 compute service) programs and should be used with care.
