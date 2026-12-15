cmake_minimum_required(VERSION 3.28)

project(ces)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED True)

# -----------------------------------------------------------------------------
# 1. EXPLICIT COMPILER CONFIGURATION
# -----------------------------------------------------------------------------

# Apply hardware optimizations globally to all C and C++ targets (x86 only;
# e.g. Apple Silicon rejects x86-64-v3).
set(CES_MARCH "x86-64-v3" CACHE STRING "Target -march; 'native' = local-only")
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
  add_compile_options(-march=${CES_MARCH})
endif()

# Force -O3 for pure Release builds (Overrides secp256k1's -O2 fallback)
add_compile_options("$<$<CONFIG:Release>:-O3>")
add_compile_options("$<$<CONFIG:Release>:-DNDEBUG>")

# For profiling builds, cleanly enforce -O3 and keep the frame pointer
add_compile_options("$<$<CONFIG:RelWithDebInfo>:-O3>")
add_compile_options("$<$<CONFIG:RelWithDebInfo>:-DNDEBUG>")
add_compile_options("$<$<CONFIG:RelWithDebInfo>:-g>")
add_compile_options("$<$<CONFIG:RelWithDebInfo>:-fno-omit-frame-pointer>")

include(FetchContent)

# If no network connection, just use cached FetchContent deps
set(FETCHCONTENT_UPDATES_DISCONNECTED ON)

# -----------------------------------------------------------------------------
# 2. SYSTEM DEPENDENCIES
# -----------------------------------------------------------------------------

find_package(Threads)

if(POLICY CMP0167)
  cmake_policy(SET CMP0167 NEW)
endif()
set(Boost_USE_STATIC_LIBS ON)
# Boost.System is header-only since 1.69 and its component config vanished in
# 1.90, so never request it. The addr2line stacktrace backend (plus
# libbacktrace below) is a Linux nicety; other platforms get a plain handler.
set(CES_BOOST_COMPONENTS log log_setup)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  list(APPEND CES_BOOST_COMPONENTS stacktrace_addr2line)
endif()
find_package(Boost 1.83.0 REQUIRED COMPONENTS ${CES_BOOST_COMPONENTS})

# -----------------------------------------------------------------------------
# 3. FETCH CONTENT DEPENDENCIES
# -----------------------------------------------------------------------------

FetchContent_Declare(
  cryptopp-cmake
  GIT_REPOSITORY https://github.com/abdes/cryptopp-cmake.git
  GIT_TAG        master
)
set(CRYPTOPP_BUILD_TESTING OFF CACHE BOOL "Disable building Crypto++ tests" FORCE)
FetchContent_MakeAvailable(cryptopp-cmake)

FetchContent_Declare(
    secp256k1
    GIT_REPOSITORY https://github.com/bitcoin-core/secp256k1.git
    GIT_TAG        v0.4.1 # Stable release with solid CMake support
)
set(SECP256K1_BUILD_TESTS OFF CACHE BOOL "Disable secp256k1 tests" FORCE)
set(SECP256K1_BUILD_EXHAUSTIVE_TESTS OFF CACHE BOOL "Disable secp256k1 exhaustive tests" FORCE)
set(SECP256K1_BUILD_BENCHMARK OFF CACHE BOOL "Disable secp256k1 benchmarks" FORCE)
set(SECP256K1_BUILD_EXAMPLES OFF CACHE BOOL "Disable secp256k1 examples" FORCE)
set(SECP256K1_DISABLE_SHARED ON CACHE BOOL "Only build static library" FORCE)
set(SECP256K1_ENABLE_MODULE_RECOVERY ON CACHE BOOL "Enable recovery module" FORCE)

FetchContent_MakeAvailable(secp256k1)

FetchContent_Declare(
    cli11_proj
    GIT_REPOSITORY https://github.com/CLIUtils/CLI11.git
    GIT_TAG        v2.6.1
)
FetchContent_MakeAvailable(cli11_proj)

FetchContent_Declare(
    minx
    GIT_REPOSITORY https://github.com/fcecin/minx.git
    GIT_TAG        main
)
set(MINX_BUILD_EXAMPLES OFF CACHE BOOL "Disable building MINX examples" FORCE)
set(MINX_BUILD_TESTS OFF CACHE BOOL "Disable building MINX tests" FORCE)
FetchContent_MakeAvailable(minx)

FetchContent_Declare(
    tomlplusplus
    GIT_REPOSITORY https://github.com/marzer/tomlplusplus.git
    GIT_TAG        v3.4.0
)
FetchContent_MakeAvailable(tomlplusplus)

# mene: the admin-panel UI library. Its build exports mene::assets, a
# dependency-free static lib carrying the embedded Lua library and browser
# renderer (see <mene/assets.h>), so the Lua encoder and the JS renderer in
# one server binary cannot skew. Bump GIT_TAG to take a new mene. Local mene
# checkout for development: cmake -DFETCHCONTENT_SOURCE_DIR_MENE=/path/to/mene
FetchContent_Declare(
    mene
    GIT_REPOSITORY https://github.com/fcecin/mene.git
    GIT_TAG        1ad758ddd51587602fe145653a45c9d76d36b11a
    SOURCE_SUBDIR  cpp
)
FetchContent_MakeAvailable(mene)

# -----------------------------------------------------------------------------
# 4. EXTERNAL PROJECT DEPENDENCIES
# -----------------------------------------------------------------------------

include(ExternalProject)

# Linux-only (see the Boost components note above). BYPRODUCTS is required
# for Ninja to know the imported .a comes from the external project.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  set(LIBBACKTRACE_PREFIX ${CMAKE_CURRENT_BINARY_DIR}/libbacktrace_install)
  set(LIBBACKTRACE_INCLUDE_DIR ${LIBBACKTRACE_PREFIX}/include)
  set(LIBBACKTRACE_LIB ${LIBBACKTRACE_PREFIX}/lib/libbacktrace.a)

  ExternalProject_Add(libbacktrace_ext
      GIT_REPOSITORY    https://github.com/ianlancetaylor/libbacktrace.git
      GIT_TAG           master
      PREFIX            ${LIBBACKTRACE_PREFIX}
      CONFIGURE_COMMAND <SOURCE_DIR>/configure --prefix=${LIBBACKTRACE_PREFIX} --enable-shared=OFF --enable-static=ON --with-pic
      BUILD_COMMAND     make
      INSTALL_COMMAND   make install
      UPDATE_COMMAND    ""
      BUILD_BYPRODUCTS  ${LIBBACKTRACE_LIB}
      LOG_DOWNLOAD ON LOG_CONFIGURE ON LOG_BUILD ON
  )

  file(MAKE_DIRECTORY ${LIBBACKTRACE_INCLUDE_DIR})

  add_library(libbacktrace STATIC IMPORTED GLOBAL)
  add_dependencies(libbacktrace libbacktrace_ext)
  set_target_properties(libbacktrace PROPERTIES
      IMPORTED_LOCATION "${LIBBACKTRACE_LIB}"
      INTERFACE_INCLUDE_DIRECTORIES "${LIBBACKTRACE_INCLUDE_DIR}"
  )
  set(CES_STACKTRACE_LIBS Boost::stacktrace_addr2line libbacktrace)
else()
  set(CES_STACKTRACE_LIBS "")
endif()

# -----------------------------------------------------------------------------
# 5. TARGETS
# -----------------------------------------------------------------------------

# Recursive so ceslib's source tree mirrors the include tree: every
# include/ces/<group>/<name>.h has its src/ceslib/<group>/<name>.cpp.
file(GLOB_RECURSE CESLIB_SOURCES CONFIGURE_DEPENDS "src/ceslib/*.cpp")

# The portable client subset: keys/protocol/client, CesPlexClient, the L2
# file/compute clients, and utils. The server half (ledger tables, VM, L2
# handlers, CesPlex bus, webadmin) is POSIX and stays off non-POSIX hosts.
# A pure client links the same subset everywhere.
# Default: full stack on Linux (the server's home), client subset elsewhere.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  set(CES_CLIENT_ONLY_DEFAULT OFF)
else()
  set(CES_CLIENT_ONLY_DEFAULT ON)
endif()
option(CES_CLIENT_ONLY "ceslib = client-side engine only"
       ${CES_CLIENT_ONLY_DEFAULT})
option(CES_AGENT "Enable the in-process operator content-moderation agent" OFF)
if(CES_CLIENT_ONLY)
  list(FILTER CESLIB_SOURCES EXCLUDE REGEX
       "src/ceslib/(server|webadmin|extension_manager|cesco|clientasync|ramfilestore|cesvm|accounts|aliases|assets|keynames)\\.cpp$")
  list(FILTER CESLIB_SOURCES EXCLUDE REGEX "src/ceslib/agent/.*\\.cpp$")
  list(FILTER CESLIB_SOURCES EXCLUDE REGEX
       "src/ceslib/l2/.*(handler|site)\\.cpp$")
  list(FILTER CESLIB_SOURCES EXCLUDE REGEX
       "src/ceslib/cesplex/(mux|meter|endpoint)\\.cpp$")
  list(FILTER CESLIB_SOURCES EXCLUDE REGEX
       "src/ceslib/(lang/.*|util/(smtp|vmprogram|kvcount))\\.cpp$")
else()
  list(FILTER CESLIB_SOURCES EXCLUDE REGEX
       "src/ceslib/client_only_compat\\.cpp$")
  if(NOT CES_AGENT)
    list(FILTER CESLIB_SOURCES EXCLUDE REGEX "src/ceslib/agent/.*\\.cpp$")
  endif()
endif()
add_library(ceslib STATIC ${CESLIB_SOURCES})

target_compile_definitions(ceslib PUBLIC BOOST_ASIO_HEADER_ONLY)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_compile_definitions(ceslib PUBLIC BOOST_STACKTRACE_USE_BACKTRACE
                                           CES_HAVE_STACKTRACE)
endif()

target_compile_options(ceslib PRIVATE -Wall -Wextra -Wpedantic)

target_include_directories(ceslib
PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/include
  ${Boost_INCLUDE_DIRS}
  ${logkv_SOURCE_DIR}/include
)

target_link_libraries(ceslib
PUBLIC
  ${Boost_LIBRARIES}
  ${CES_STACKTRACE_LIBS}
  cryptopp::cryptopp
  secp256k1
  minxlib
  mene::assets
  Threads::Threads
  ${CMAKE_DL_LIBS}
  tomlplusplus::tomlplusplus
)

execute_process(
  COMMAND git rev-parse HEAD
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
  OUTPUT_VARIABLE GIT_COMMIT_HASH
  OUTPUT_STRIP_TRAILING_WHITESPACE
  ERROR_QUIET)
execute_process(
  COMMAND bash -c "date -u -d \"$(git log -1 --format=%ci)\" '+%Y-%m-%d %H:%M:%S UTC'"
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
  OUTPUT_VARIABLE GIT_COMMIT_DATE
  OUTPUT_STRIP_TRAILING_WHITESPACE
  ERROR_QUIET)
if(NOT GIT_COMMIT_HASH)
  set(GIT_COMMIT_HASH "unknown")
endif()
if(NOT GIT_COMMIT_DATE)
  set(GIT_COMMIT_DATE "unknown")
endif()

# Every executable needs the full ceslib; a client-only build ships only the
# library for a downstream to link.
if(NOT CES_CLIENT_ONLY)
file(GLOB CES_CPP "src/ces/*.cpp")
add_executable(ces ${CES_CPP})
target_link_libraries(ces PRIVATE ceslib CLI11::CLI11)
target_link_options(ces PRIVATE "-Wl,-z,noexecstack")
target_compile_definitions(ces PRIVATE CES_GIT_HASH="${GIT_COMMIT_HASH}")
set_target_properties(ces PROPERTIES OUTPUT_NAME "ces")

# cesh is a library, ceshcore, plus a one-line main (cesh_main.cpp). The tests
# link ceshcore, and cesh chat runs cesh commands in-process through it
# (cesh_run.h). ceshcore also holds the manual: the pages in src/cesh/docs/,
# compiled in, and the code that shows them (src/cesh/man/).
file(GLOB_RECURSE CESH_MAN_PAGES CONFIGURE_DEPENDS
     "${CMAKE_CURRENT_SOURCE_DIR}/src/cesh/docs/*.md")
set(CESH_MAN_GEN "${CMAKE_CURRENT_BINARY_DIR}/generated/cesh_manual_pages.cpp")
add_custom_command(
  OUTPUT ${CESH_MAN_GEN}
  COMMAND ${CMAKE_COMMAND}
          -DDOCS_DIR=${CMAKE_CURRENT_SOURCE_DIR}/src/cesh/docs
          -DOUT=${CESH_MAN_GEN}
          -P ${CMAKE_CURRENT_SOURCE_DIR}/src/cesh/man/embed_docs.cmake
  DEPENDS ${CESH_MAN_PAGES} ${CMAKE_CURRENT_SOURCE_DIR}/src/cesh/man/embed_docs.cmake
  COMMENT "Embedding the cesh manual"
  VERBATIM)
file(GLOB CESH_CPP CONFIGURE_DEPENDS "src/cesh/*.cpp" "src/cesh/man/*.cpp"
     "src/cesh/chat/*.cpp")
list(FILTER CESH_CPP EXCLUDE REGEX "src/cesh/cesh_main\\.cpp$")
add_library(ceshcore STATIC ${CESH_CPP} ${CESH_MAN_GEN})
target_include_directories(ceshcore PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src/cesh)
target_link_libraries(ceshcore PUBLIC ceslib CLI11::CLI11)
target_compile_definitions(ceshcore PRIVATE CES_GIT_HASH="${GIT_COMMIT_HASH}")

add_executable(cesh src/cesh/cesh_main.cpp)
target_link_libraries(cesh PRIVATE ceshcore)
target_link_options(cesh PRIVATE "-Wl,-z,noexecstack")
set_target_properties(cesh PROPERTIES OUTPUT_NAME "cesh")

# ceshd runs cesh commands for many people. A request carries the cesh
# environment (the wallet, a server), the arguments, and the stdin, stdout
# and stderr of the command. A confined child runs the command through
# ceshcore (src/ceshd/ceshd.h). It needs Linux: Landlock, pidfd and
# close_range. The jail needs the Landlock TCP rules (ABI 4, Linux 6.7) in
# the kernel headers. With older headers the build skips ceshd.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  include(CheckCXXSourceCompiles)
  check_cxx_source_compiles("
    #include <linux/landlock.h>
    int main() {
      landlock_ruleset_attr a{};
      a.handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;
      return a.handled_access_net == 0;
    }" CES_LANDLOCK_TCP)
  if(CES_LANDLOCK_TCP)
    add_executable(ceshd src/ceshd/main.cpp src/ceshd/ceshd.cpp src/ceshd/jail.cpp)
    target_link_libraries(ceshd PRIVATE ceshcore)
    target_link_options(ceshd PRIVATE "-Wl,-z,noexecstack")
    set_target_properties(ceshd PROPERTIES OUTPUT_NAME "ceshd")
  else()
    message(STATUS "ceshd: not built, the kernel headers have no Landlock TCP rules (Linux 6.7)")
  endif()
endif()

file(GLOB CESBENCH_CPP "src/cesbench/*.cpp")
add_executable(cesbench ${CESBENCH_CPP})
target_link_libraries(cesbench PRIVATE ceslib CLI11::CLI11)
target_link_options(cesbench PRIVATE "-Wl,-z,noexecstack")
set_target_properties(cesbench PROPERTIES OUTPUT_NAME "cesbench")

file(GLOB CESVMBENCH_CPP "src/cesvmbench/*.cpp")
add_executable(cesvmbench ${CESVMBENCH_CPP})
target_link_libraries(cesvmbench PRIVATE ceslib)
target_link_options(cesvmbench PRIVATE "-Wl,-z,noexecstack")
set_target_properties(cesvmbench PROPERTIES OUTPUT_NAME "cesvmbench")

add_executable(cesproxy src/cesproxy/main.cpp)
target_link_libraries(cesproxy PRIVATE ceslib CLI11::CLI11)
target_link_options(cesproxy PRIVATE "-Wl,-z,noexecstack")
set_target_properties(cesproxy PROPERTIES OUTPUT_NAME "cesproxy")

add_executable(cesc src/cesc/main.cpp)
target_link_libraries(cesc PRIVATE ceslib CLI11::CLI11)
target_link_options(cesc PRIVATE "-Wl,-z,noexecstack")
set_target_properties(cesc PROPERTIES OUTPUT_NAME "cesc")

add_executable(cescompmockd src/cescompmockd/main.cpp)
target_link_options(cescompmockd PRIVATE "-Wl,-z,noexecstack")
set_target_properties(cescompmockd PROPERTIES OUTPUT_NAME "cescompmockd")

# The compute child; also the only LuaJIT consumer, so the pkg-config
# requirement lives with it.
find_package(PkgConfig REQUIRED)
pkg_check_modules(LUAJIT REQUIRED luajit)
add_executable(cesluajitd
  src/cesluajitd/main.cpp
  src/cesluajitd/sha256.cpp
)
target_include_directories(cesluajitd PRIVATE ${LUAJIT_INCLUDE_DIRS})
target_link_libraries(cesluajitd PRIVATE ${LUAJIT_LIBRARIES} ceslib)
target_link_directories(cesluajitd PRIVATE ${LUAJIT_LIBRARY_DIRS})
target_link_options(cesluajitd PRIVATE "-Wl,-z,noexecstack")
set_target_properties(cesluajitd PROPERTIES OUTPUT_NAME "cesluajitd")
endif()  # NOT CES_CLIENT_ONLY: tools, cesluajitd, and LuaJIT all skipped

# -----------------------------------------------------------------------------
# 6. OPTIONAL: the hyle consensus engine (core + services) for cesluajitd
# -----------------------------------------------------------------------------
# Enabled by build.sh --hyle (-DCES_HYLE=ON). Fetches hyle from GitHub like every
# other dep (no local paths). hyle transitively pulls malachite-cpp (its Rust core,
# via corrosion) and builds hyle (core) + hyle_services (the node facilities: kv +
# the a/e economy + mempool + the consensus-drive runtime; embedded, it builds the
# libs only, not morphe's CLI or tests). cesluajitd links hyle_services (which
# PUBLIC-links core), so the C++ side can drive a blockchain node over its own
# transport. Wired now; unused (no #include) until cesluajitd starts using it.
option(CES_HYLE "Fetch + link the hyle consensus engine (core + services) into cesluajitd" OFF)
if(CES_HYLE AND NOT CES_CLIENT_ONLY)
  FetchContent_Declare(
    hyle
    GIT_REPOSITORY https://github.com/fcecin/hyle.git
    GIT_TAG        a655bb59b2e1b627f4d12ed1b7731de2c488b31a
  )
  FetchContent_MakeAvailable(hyle)
  target_link_libraries(cesluajitd PRIVATE hyle_services)
  target_compile_definitions(cesluajitd PRIVATE CES_HYLE=1)
  # cesh links it too, for the client-side hyle verbs (build + sign ops, speak a
  # chain's line protocol). Linked to the cesh target only, never ceslib: the CES
  # client engine stays hyle-free; all hyle knowledge rides in the shell.
  target_link_libraries(ceshcore PUBLIC hyle_services)
  target_compile_definitions(ceshcore PRIVATE CES_HYLE=1)
  message(STATUS "CES_HYLE ON: cesluajitd + cesh link hyle_services (+ core) from github.com/fcecin/hyle")
endif()

# Outbound mail: builtin:mail + the SMTP/TLS client. Off by default; build.sh
# --mail. Needs system OpenSSL.
option(CES_MAIL "Enable outbound mail (builtin:mail + SMTP with TLS)" OFF)
if(CES_MAIL AND NOT CES_CLIENT_ONLY)
  find_package(OpenSSL REQUIRED)
  target_link_libraries(ceslib PUBLIC OpenSSL::SSL OpenSSL::Crypto)
  target_compile_definitions(ceslib PUBLIC CES_MAIL=1)
  target_compile_definitions(cesluajitd PRIVATE CES_MAIL=1)
  message(STATUS "CES_MAIL ON: builtin:mail + SMTP/TLS (OpenSSL)")
endif()

# builtin:think HTTPS backend (OpenAI-format chat API over TLS). Off by
# default; build.sh --think. Needs system OpenSSL. Without it builtin:think
# still builds and mounts, but has no backend and answers DISABLED.
option(CES_THINK "Enable the builtin:think HTTPS backend (OpenSSL)" OFF)
if(CES_THINK AND NOT CES_CLIENT_ONLY)
  target_compile_definitions(ceslib PUBLIC CES_THINK=1)
  message(STATUS "CES_THINK ON: builtin:think HTTPS backend (OpenSSL)")
endif()

# Operator content-moderation agent (in-process behind CES_AGENT). Off by
# default; build.sh --agent. Uses its own independent ThinkHttpsBackend
# instance (configured under [agent]), completely separate from builtin:think.
if(CES_AGENT AND NOT CES_CLIENT_ONLY)
  target_compile_definitions(ceslib PUBLIC CES_AGENT=1)
  message(STATUS "CES_AGENT ON: building in-process operator content-moderation agent")
endif()

# Shared OpenAI-format HTTP/HTTPS backend (ThinkHttpsBackend) used by
# builtin:think (CES_THINK) and/or the content-moderation agent (CES_AGENT).
if((CES_THINK OR CES_AGENT) AND NOT CES_CLIENT_ONLY)
  find_package(OpenSSL REQUIRED)
  target_link_libraries(ceslib PUBLIC OpenSSL::SSL OpenSSL::Crypto)
  target_compile_definitions(ceslib PUBLIC CES_THINK_HTTPS=1)
endif()

include(${CMAKE_CURRENT_LIST_DIR}/cmake/QtDiscovery.cmake)
find_package(Qt6 QUIET COMPONENTS Widgets Network)
if(Qt6_FOUND AND NOT CES_CLIENT_ONLY)
  set(CMAKE_AUTOMOC ON)
  add_executable(cesqt
    src/cesqt/main.cpp
    src/cesqt/rpcserver.cpp
    src/cesqt/rpcserver.h
    src/cesqt/console.h
    src/cesqt/about.h
    src/cesqt/appmodel.h)
  target_link_libraries(cesqt PRIVATE ceslib Qt6::Widgets Qt6::Network)
  target_compile_definitions(cesqt PRIVATE
    CES_GIT_HASH="${GIT_COMMIT_HASH}"
    CES_GIT_DATE="${GIT_COMMIT_DATE}"
    CES_BUILD_TYPE="${CMAKE_BUILD_TYPE}"
    CES_COMPILER="${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}")
  set_target_properties(cesqt PROPERTIES OUTPUT_NAME "cesqt")
  message(STATUS "Qt6 found — cesqt will be built")
else()
  message(STATUS "Qt6 not found — cesqt will not be built")
endif()

option(CES_BUILD_TESTS "Build unit tests" ON)
if(CES_BUILD_TESTS AND NOT CES_CLIENT_ONLY)
  enable_testing()
  add_subdirectory(tests)
endif()