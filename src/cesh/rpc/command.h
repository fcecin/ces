// `cesh rpc`: one process that answers JSON requests on stdin, one line each, so
// a program does not start a cesh for each command. The manual page is
// docs/rpc.md.

#pragma once

#include <CLI/CLI.hpp>

CLI::App* addRpcCommand(CLI::App& app);

// Serve until the end of stdin or a `shutdown` request. Returns the exit code.
int runRpc();
