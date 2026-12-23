#include <ces/util/filesync.h>

#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

namespace ces {

void fsyncPathBestEffort(const std::filesystem::path& p) {
#ifndef _WIN32
  int fd = ::open(p.string().c_str(), O_RDONLY);
  if (fd >= 0) {
    (void)::fsync(fd);
    ::close(fd);
  }
#else
  (void)p;
#endif
}

void fsyncParentDirBestEffort(const std::filesystem::path& p) {
#ifndef _WIN32
  auto parent = p.parent_path();
  if (parent.empty()) return;
  int fd = ::open(parent.string().c_str(), O_RDONLY | O_DIRECTORY);
  if (fd >= 0) {
    (void)::fsync(fd);
    ::close(fd);
  }
#else
  (void)p;
#endif
}

void writeBeforeRename(const std::filesystem::path& p) {
#ifdef __linux__
  // The order is enough here. An fsync also waits for the cache of the disk.
  int fd = ::open(p.string().c_str(), O_RDONLY);
  if (fd < 0) return;
  (void)::sync_file_range(fd, 0, 0,
                          SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE |
                              SYNC_FILE_RANGE_WAIT_AFTER);
  ::close(fd);
#else
  fsyncPathBestEffort(p);
#endif
}

}  // namespace ces
