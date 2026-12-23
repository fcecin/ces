// Rent for a time that did not pass: a test ages a file, and does not wait.

#pragma once

#include <boost/filesystem.hpp>
#include <boost/test/unit_test.hpp>
#include <toml++/toml.hpp>

#include <cstdint>
#include <fstream>

namespace ces {

// Move the last rent charge in `sidecar` back by `ageUs`, as if that time had
// passed at the full rent multiplier (10000 bp).
inline void ageRent(const boost::filesystem::path& sidecar, uint64_t ageUs) {
  toml::table t = toml::parse_file(sidecar.string());
  const auto last = t["last_rent_us"].value<int64_t>();
  const auto index = t["rent_index"].value<int64_t>();
  BOOST_REQUIRE(last && index);
  t.insert_or_assign("last_rent_us", *last - static_cast<int64_t>(ageUs));
  t.insert_or_assign("rent_index", *index - static_cast<int64_t>(ageUs / 1000 * 10000));
  std::ofstream(sidecar.string(), std::ios::trunc) << t << '\n';
}

}  // namespace ces
