// Entry point for the portable client/cesh unit test binary (`ceshtests`).
// Uses Boost.Test's header-only implementation so client-only builds on
// Windows, macOS, BSD/Unix, and minimal Linux need no extra Boost libraries
// beyond log and log_setup.

#include <cstddef>

// Boost.Test installs a sigaltstack of size SIGSTKSZ on startup. On musl and
// pre-2.34 glibc, SIGSTKSZ is a fixed 8 KiB constant, which is smaller than
// the Linux kernel's required signal frame on CPUs with large XSAVE state
// (AVX-512 / AMX), causing sigaltstack() to fail with ENOMEM before any test
// runs. Disable the alternate signal stack there.
#if defined(__linux__) && \
    (!defined(__GLIBC__) || __GLIBC__ < 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ < 34))
#define BOOST_TEST_DISABLE_ALT_STACK
#endif

#define BOOST_TEST_MODULE CeshPortableTests
#include <boost/test/included/unit_test.hpp>
