#pragma once

// Puts a file on the disk, for a file that must be there after a power loss. An error is
// ignored.

#include <filesystem>

namespace ces {

// Waits until the disk has the file.
void fsyncPathBestEffort(const std::filesystem::path& p);

// Waits until the disk has the names in the directory of the file.
void fsyncParentDirBestEffort(const std::filesystem::path& p);

// The bytes of a new file go to the disk before the rename that names it. XFS, for
// one, can save the rename first, and a power loss then leaves an empty file.
void writeBeforeRename(const std::filesystem::path& p);

}  // namespace ces
