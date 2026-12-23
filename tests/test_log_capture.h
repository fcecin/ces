#pragma once

#include <minx/blog.h>

#include <boost/log/attributes/value_extraction.hpp>
#include <boost/log/core.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/make_shared.hpp>

#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace ces::test {

// Keeps the log lines from `level` up while it lives, for a test of a line of `module`.
// `vars` are the string values (VAR, SVAR) that the text gives after each message.
class LogCapture {
  using Backend = boost::log::sinks::text_ostream_backend;
  using Sink = boost::log::sinks::synchronous_sink<Backend>;

public:
  LogCapture(std::string module, blog::severity_level level, std::vector<std::string> vars)
      : module_(std::move(module)) {
    auto backend = boost::make_shared<Backend>();
    backend->add_stream(text_);
    sink_ = boost::make_shared<Sink>(backend);
    sink_->set_formatter([vars = std::move(vars)](const boost::log::record_view& rec,
                                                  boost::log::formatting_ostream& os) {
      if (auto m = boost::log::extract<std::string>("Message", rec)) os << m.get();
      for (const auto& var : vars)
        if (auto v = boost::log::extract<std::string>(var, rec)) os << ' ' << var << '=' << v.get();
    });
    boost::log::core::get()->add_sink(sink_);
    blog::set_level(module_, level);
  }
  ~LogCapture() {
    blog::set_level(module_, blog::fatal);
    boost::log::core::get()->remove_sink(sink_);
  }
  LogCapture(const LogCapture&) = delete;
  LogCapture& operator=(const LogCapture&) = delete;

  std::string text() const {
    sink_->flush();
    return text_->str();
  }
  bool has(const std::string& words) const { return text().find(words) != std::string::npos; }

private:
  std::string module_;
  boost::shared_ptr<std::ostringstream> text_ = boost::make_shared<std::ostringstream>();
  boost::shared_ptr<Sink> sink_;
};

} // namespace ces::test
