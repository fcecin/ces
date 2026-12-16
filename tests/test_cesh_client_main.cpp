// Entry point for the portable client/cesh unit test binary (`ceshtests`).
// Uses Boost.Test's header-only implementation so client-only builds on
// Windows, macOS, BSD/Unix, and minimal Linux need no extra Boost libraries
// beyond log and log_setup.

#define BOOST_TEST_MODULE CeshPortableTests
#include <boost/test/included/unit_test.hpp>
