// The cesh program. All of cesh is in the ceshcore library, so the tests and
// cesh chat can run cesh commands in-process (cesh_run.h).

#include "cesh_run.h"
#include "platform.h"

#include <exception>
#include <iostream>

int main(int argc, char* argv[]) {
  ces::platform::initConsole();
  try {
    return ceshRun(argc, argv);
  } catch (const std::exception& e) {
    std::cerr << "Error: " << e.what() << "\n";
  } catch (...) {
    std::cerr << "Error: unknown exception\n";
  }
  return 1;
}
