if(CES_CLIENT_ONLY)
  if(TARGET ceshcore)
    # Portable client + cesh unit tests. Uses header-only Boost.Test
    # (test_cesh_client_main.cpp) so no Boost.UnitTestFramework or
    # Boost.Filesystem binary library is needed on Windows, macOS, BSD, or
    # minimal Linux hosts.
    add_executable(ceshtests
      test_cesh_client_main.cpp
      test_cesh_portable.cpp
      test_cesh_run.cpp
      test_cesh_tui.cpp
      test_cesh_man.cpp
      test_cesh_chat.cpp
      test_fileperm.cpp
      test_hex.cpp
      test_buffer.cpp
    )
    target_link_libraries(ceshtests PRIVATE ceslib ceshcore)
    if(CES_NOEXECSTACK_FLAGS)
      target_link_options(ceshtests PRIVATE ${CES_NOEXECSTACK_FLAGS})
    endif()
    add_test(NAME CeshTests COMMAND ceshtests)
  endif()
  return()
endif()

find_package(Boost 1.83.0 REQUIRED COMPONENTS unit_test_framework filesystem)

# All tests in one binary
file(GLOB TEST_SOURCES CONFIGURE_DEPENDS "*.cpp")
list(FILTER TEST_SOURCES EXCLUDE REGEX "test_cesh_client_main\\.cpp$")

add_executable(cestests ${TEST_SOURCES})

target_link_libraries(cestests
  PRIVATE
    ceslib
    ceshcore
    Boost::unit_test_framework
    Boost::filesystem
)

# Repo root, so tests can read in-tree source assets (e.g. the shipped
# /s/dice.lua under extensions/) instead of hardcoding a path
# relative to the build dir.
target_compile_definitions(cestests PRIVATE CES_SOURCE_DIR="${CMAKE_SOURCE_DIR}")

# With --hyle, the tests link hyle too, so HyleSoloTests can be a real client: it encodes
# and SIGNS its own chain ops, exactly as an outside user would, and hands the bytes to the
# extension. Without hyle, test_hyle.cpp compiles to nothing.
if(CES_HYLE)
  target_link_libraries(cestests PRIVATE hyle_services)
  target_compile_definitions(cestests PRIVATE CES_HYLE=1)
endif()

# E2E tests need the binaries they shell out to, plus the compute
# child stub (the handler fork+execs cescompmockd).
add_dependencies(cestests cesh cesc cesproxy cesvmbench cescompmockd cesluajitd cesluaworkerd)
# The ceshd wire tests use its client side (src/ceshd/ceshd.cpp). The E2E
# tests start ceshd, so they build only when ceshd builds (CES_CESHD).
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_sources(cestests PRIVATE ${CMAKE_SOURCE_DIR}/src/ceshd/ceshd.cpp)
  target_include_directories(cestests PRIVATE ${CMAKE_SOURCE_DIR}/src/ceshd)
  if(TARGET ceshd)
    add_dependencies(cestests ceshd)
    target_sources(cestests PRIVATE ${CMAKE_SOURCE_DIR}/src/ceshd/jail.cpp)
    target_compile_definitions(cestests PRIVATE CES_CESHD=1)
  endif()
endif()
if(Qt6_FOUND)
  add_dependencies(cestests cesqt)
endif()

add_test(NAME CesTests COMMAND cestests)
