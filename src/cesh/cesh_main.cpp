// The cesh program. All of cesh is in the ceshcore library, so the tests and
// cesh chat can run cesh commands in-process (cesh_run.h).

#include "cesh_run.h"
#include "platform.h"

int main(int argc, char* argv[]) {
  ces::platform::initConsole();
  return ceshRun(argc, argv);
}
