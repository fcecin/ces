// setSecurePermission (ces/util/fileperm.h): owner-only access. A file gets
// 0600. A directory gets 0700: without the execute bit, nobody can open the
// files in it, also not the owner (cesh made ~/.cesh that way, and then could
// not read ~/.cesh/CESH_WALLET).

#include "test_portable_tmp.h"

#include <ces/util/fileperm.h>

#include <boost/test/unit_test.hpp>

#include <filesystem>
#include <fstream>
#include <string>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#endif

namespace sfs = std::filesystem;

#ifdef _WIN32
namespace {
bool hasProtectedDacl(const sfs::path& p) {
  PSECURITY_DESCRIPTOR pSD = nullptr;
  PACL dacl = nullptr;
  if (::GetNamedSecurityInfoW(p.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                              nullptr, nullptr, &dacl, nullptr, &pSD) != ERROR_SUCCESS) {
    return false;
  }
  SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
  DWORD rev = 0;
  bool ok = ::GetSecurityDescriptorControl(pSD, &ctrl, &rev) != 0 &&
            (ctrl & SE_DACL_PROTECTED) != 0 && dacl != nullptr;
  ::LocalFree(pSD);
  return ok;
}
}  // namespace
#endif

BOOST_AUTO_TEST_SUITE(FilePermTests)

BOOST_AUTO_TEST_CASE(Directory_StaysUsable_File_IsOwnerReadWrite) {
  ces::test_util::TempDirGuard base("fp");

  sfs::path dir = base.path / "home";
  sfs::create_directories(dir);
  BOOST_CHECK_EQUAL(ces::setSecurePermission(dir), "");
#ifdef _WIN32
  BOOST_CHECK(hasProtectedDacl(dir));
#else
  BOOST_CHECK(sfs::status(dir).permissions() == sfs::perms::owner_all);
#endif

  sfs::path file = dir / "CESH_WALLET";
  std::ofstream(file) << "00ab\n";
  BOOST_CHECK(sfs::exists(file));   // the directory can be entered
  BOOST_CHECK_EQUAL(ces::setSecurePermission(file), "");
#ifdef _WIN32
  BOOST_CHECK(hasProtectedDacl(file));
#else
  BOOST_CHECK(sfs::status(file).permissions() ==
              (sfs::perms::owner_read | sfs::perms::owner_write));
#endif
  std::ifstream in(file);
  std::string line;
  BOOST_CHECK(std::getline(in, line) && line == "00ab");
}

BOOST_AUTO_TEST_SUITE_END()
