#include <ces/util/fileperm.h>

#include <exception>
#include <system_error>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
#endif

namespace ces {

std::string setSecurePermission(const std::filesystem::path& path) {
  try {
#ifdef _WIN32
    const wchar_t* sddl = L"D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FA;;;OW)";
    PSECURITY_DESCRIPTOR pSD = nullptr;
    if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(
          sddl, SDDL_REVISION_1, &pSD, nullptr)) {
      return "Error: " + std::system_category().message(::GetLastError());
    }
    struct SdGuard {
      PSECURITY_DESCRIPTOR sd;
      ~SdGuard() { if (sd) ::LocalFree(sd); }
    } sdGuard{pSD};

    // Open with FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS so
    // files, directories, and AF_UNIX socket reparse points all receive the
    // protected DACL without chasing reparse targets.
    HANDLE h = ::CreateFileW(
      path.c_str(), WRITE_DAC,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
      nullptr, OPEN_EXISTING,
      FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
      nullptr);
    if (h != INVALID_HANDLE_VALUE) {
      BOOL ok = ::SetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, pSD);
      DWORD err = ok ? 0 : ::GetLastError();
      ::CloseHandle(h);
      if (!ok) return "Error: " + std::system_category().message(err);
      return "";
    }
    if (!::SetFileSecurityW(path.c_str(), DACL_SECURITY_INFORMATION, pSD)) {
      return "Error: " + std::system_category().message(::GetLastError());
    }
#else
    const auto mode = std::filesystem::is_directory(path)
      ? std::filesystem::perms::owner_all
      : std::filesystem::perms::owner_read | std::filesystem::perms::owner_write;
    std::filesystem::permissions(path, mode, std::filesystem::perm_options::replace);
#endif
  } catch (const std::exception& e) {
    return std::string("Error: ") + e.what();
  }
  return "";
}

}  // namespace ces
