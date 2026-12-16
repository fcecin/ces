#pragma once

// Filesystem permission helper.

#include <filesystem>
#include <string>

namespace ces {

// Restrict `path` to its owner.
// POSIX: 0600 for a file, 0700 for a directory (a directory needs the execute
// bit to be entered).
// Windows: protected DACL granting full control only to Built-in
// Administrators, SYSTEM, and Owner (handles files, directories, and AF_UNIX
// reparse points).
// Returns "" on success, error string on failure.
std::string setSecurePermission(const std::filesystem::path& path);

}  // namespace ces
