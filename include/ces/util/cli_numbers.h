// cli_numbers.h - the numbers of a command line are decimal, or hex with 0x.

#pragma once

#include <algorithm>
#include <string>

#include <CLI/CLI.hpp>

namespace ces {

// CLI11 reads a number as C does, so a zero in front makes it octal, and
// `cesh transfer bob 0100` pays 64. So each number option of `app` and of its
// subcommands drops these zeros first. Call it after the last add_option.
inline void readNumbersAsDecimal(CLI::App& app) {
  for (CLI::Option* o : app.get_options()) {
    const std::string type = o->get_type_name();
    if (type.rfind("UINT", 0) != 0 && type.rfind("INT", 0) != 0) continue;
    o->transform(
      [](std::string s) {
        if (!s.empty() && s.find_first_not_of("0123456789") == std::string::npos)
          s.erase(0, std::min(s.find_first_not_of('0'), s.size() - 1));
        return s;
      },
      "", "");
  }
  for (CLI::App* sub : app.get_subcommands([](CLI::App*) { return true; }))
    readNumbersAsDecimal(*sub);
}

} // namespace ces
