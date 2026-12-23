// SMTP submission client tests. An in-process mock SMTP server accepts one
// connection, speaks enough SMTP to complete a submission, and records the AUTH
// exchange + envelope + DATA payload. smtpSend is exercised against it, proving
// the client's handshake, AUTH LOGIN (mocked credentials), and message framing.
// TLS is not implemented and is not exercised here (see util/smtp.h).

#ifdef CES_MAIL

#define BOOST_TEST_DYN_LINK
#include "test_common.h"
#include "test_compute_wait.h"   // waitUntil

#include <ces/util/smtp.h>

#include <boost/asio.hpp>
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <regex>
#include <sstream>
#include <string>
#include <thread>

using namespace ces;
using boost::asio::ip::tcp;

namespace {

struct MockSmtp {
  boost::asio::io_context io;
  tcp::acceptor acc;
  std::thread th;
  uint16_t port = 0;
  std::string authUserB64, authPassB64, mailFrom, rcptTo, data;
  std::atomic<bool> completed{false};   // the mock's thread sets it

  MockSmtp() : acc(io, tcp::endpoint(tcp::v4(), 0)) {
    port = acc.local_endpoint().port();
    th = std::thread([this] { run(); });
  }
  ~MockSmtp() {
    io.stop();
    if (th.joinable()) th.join();
  }

  static std::string line(tcp::socket& s, boost::asio::streambuf& b) {
    boost::asio::read_until(s, b, "\r\n");
    std::istream is(&b);
    std::string l;
    std::getline(is, l);
    if (!l.empty() && l.back() == '\r') l.pop_back();
    return l;
  }
  static void say(tcp::socket& s, const std::string& r) {
    boost::asio::write(s, boost::asio::buffer(r + "\r\n"));
  }

  void run() {
    try {
      tcp::socket s(io);
      boost::system::error_code ec;
      acc.accept(s, ec);
      if (ec) return;
      boost::asio::streambuf b;
      say(s, "220 mock ESMTP");
      for (;;) {
        std::string l = line(s, b);
        if (l.rfind("EHLO", 0) == 0) {
          say(s, "250-mock");
          say(s, "250 AUTH LOGIN");
        } else if (l == "AUTH LOGIN") {
          say(s, "334 VXNlcm5hbWU6");
          authUserB64 = line(s, b);
          say(s, "334 UGFzc3dvcmQ6");
          authPassB64 = line(s, b);
          say(s, "235 ok");
        } else if (l.rfind("MAIL FROM:", 0) == 0) {
          mailFrom = l;
          say(s, "250 ok");
        } else if (l.rfind("RCPT TO:", 0) == 0) {
          rcptTo = l;
          say(s, "250 ok");
        } else if (l == "DATA") {
          say(s, "354 go");
          for (;;) {
            std::string d = line(s, b);
            if (d == ".") break;
            data += d + "\n";
          }
          say(s, "250 queued");
          completed = true;
        } else if (l == "QUIT") {
          say(s, "221 bye");
          break;
        } else {
          say(s, "250 ok");
        }
      }
    } catch (...) {
    }
  }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(SmtpTests)

BOOST_AUTO_TEST_CASE(Submit_WithAuth_DeliversEnvelopeAndBody) {
  MockSmtp mock;
  SmtpConfig cfg;
  cfg.host = "127.0.0.1";
  cfg.port = mock.port;
  cfg.from = "relay@ces";
  cfg.user = "u";
  cfg.pass = "p";
  std::string err;
  bool ok = smtpSend(cfg, "claudia@example.com", "Subject X", "Body Y",
                     nullptr, &err);
  BOOST_CHECK_MESSAGE(ok, "smtpSend failed: " << err);

  waitUntil([&] { return mock.completed.load(); });

  BOOST_CHECK(mock.completed);
  BOOST_CHECK_EQUAL(mock.mailFrom, "MAIL FROM:<relay@ces>");
  BOOST_CHECK_EQUAL(mock.rcptTo, "RCPT TO:<claudia@example.com>");
  BOOST_CHECK(mock.data.find("Subject: Subject X") != std::string::npos);
  BOOST_CHECK(mock.data.find("To: claudia@example.com") != std::string::npos);
  BOOST_CHECK(mock.data.find("Body Y") != std::string::npos);
  BOOST_CHECK_EQUAL(mock.authUserB64, "dQ==");   // base64("u")
  BOOST_CHECK_EQUAL(mock.authPassB64, "cA==");   // base64("p")
}

BOOST_AUTO_TEST_CASE(Submit_WithAttachment_SendsMimeMultipart) {
  MockSmtp mock;
  SmtpConfig cfg;
  cfg.host = "127.0.0.1";
  cfg.port = mock.port;
  cfg.from = "relay@ces";
  MailAttachment att;
  att.filename = "note.txt";
  att.contentType = "text/plain";
  att.data = "hi";   // base64 -> "aGk="
  std::string err;
  bool ok = smtpSend(cfg, "u@example.com", "Subj", "Text body", &att, &err);
  BOOST_CHECK_MESSAGE(ok, "smtpSend failed: " << err);

  waitUntil([&] { return mock.completed.load(); });

  BOOST_CHECK(mock.completed);
  BOOST_CHECK(mock.data.find("multipart/mixed") != std::string::npos);
  BOOST_CHECK(mock.data.find("filename=\"note.txt\"") != std::string::npos);
  BOOST_CHECK(mock.data.find("Content-Transfer-Encoding: base64") !=
              std::string::npos);
  BOOST_CHECK(mock.data.find("Text body") != std::string::npos);
  BOOST_CHECK(mock.data.find("aGk=") != std::string::npos);   // base64("hi")
}

// Regression for review item 7 (SMTP injection). 'to' and 'subject' are
// program-controlled via ces.mail_send (length-checked only), so a CRLF must not
// smuggle a second SMTP command (RCPT TO / BCC) or a forged header. smtpSend
// rejects a control char in the envelope/header fields BEFORE any network I/O.
// No mock: the point is that nothing is sent. The "control character" error
// discriminates the fix from an ordinary connect failure -- without the fix,
// smtpSend would try to connect (and err would be a connect/resolve message)
// while smuggling the injected RCPT into the dialog.
BOOST_AUTO_TEST_CASE(RejectsCrlfInjectionInEnvelope) {
  SmtpConfig cfg;
  cfg.host = "127.0.0.1";
  cfg.port = 1;   // nothing listening; the fix must reject before connecting
  cfg.from = "relay@ces";

  std::string err;
  bool ok = smtpSend(cfg, "victim@example.com>\r\nRCPT TO:<attacker@evil.com",
                     "Subj", "Body", nullptr, &err);
  BOOST_CHECK(!ok);
  BOOST_CHECK_MESSAGE(err.find("control character") != std::string::npos,
                      "expected a CRLF rejection, got: " << err);

  // A CRLF in the subject (which lands in a header) is refused the same way.
  std::string err2;
  bool ok2 = smtpSend(cfg, "ok@example.com", "Subj\r\nBcc: evil@evil.com",
                      "Body", nullptr, &err2);
  BOOST_CHECK(!ok2);
  BOOST_CHECK(err2.find("control character") != std::string::npos);
}

// SMTP has one line end, CR LF. A text with lone LF or CR goes out with CR LF,
// and a dot alone on a line does not end the mail.
BOOST_AUTO_TEST_CASE(Submit_TextLinesEndInCrlf) {
  boost::asio::io_context io;
  tcp::acceptor acc(io, tcp::endpoint(tcp::v4(), 0));
  std::string raw;
  std::thread relay([&] {
    try {
      tcp::socket s(io);
      acc.accept(s);
      boost::asio::streambuf b;
      MockSmtp::say(s, "220 mock");
      for (;;) {
        const std::string l = MockSmtp::line(s, b);
        if (l == "DATA") {
          MockSmtp::say(s, "354 go");
          const size_t n = boost::asio::read_until(s, b, "\r\n.\r\n");
          raw.assign(boost::asio::buffers_begin(b.data()),
                     boost::asio::buffers_begin(b.data()) + n);
          b.consume(n);
          MockSmtp::say(s, "250 queued");
        } else if (l == "QUIT") {
          MockSmtp::say(s, "221 bye");
          break;
        } else {
          MockSmtp::say(s, "250 ok");
        }
      }
    } catch (...) {
    }
  });
  SmtpConfig cfg;
  cfg.host = "127.0.0.1";
  cfg.port = acc.local_endpoint().port();
  cfg.from = "relay@ces";
  std::string err;
  const bool ok = smtpSend(cfg, "u@example.com", "S",
                           "one\ntwo\n.\nfour\r\nfive\rsix", nullptr, &err);
  relay.join();
  BOOST_CHECK_MESSAGE(ok, "smtpSend failed: " << err);
  BOOST_CHECK(raw.find("one\r\ntwo\r\n..\r\nfour\r\nfive\r\nsix\r\n") !=
              std::string::npos);
}

// A text with letters above ASCII says that it is UTF-8, also with no
// attachment, and its subject goes out in RFC 2047 words.
BOOST_AUTO_TEST_CASE(Submit_Utf8TextAndSubjectAreDeclared) {
  MockSmtp mock;
  SmtpConfig cfg;
  cfg.host = "127.0.0.1";
  cfg.port = mock.port;
  cfg.from = "relay@ces";
  std::string err;
  const bool ok = smtpSend(cfg, "u@example.com", "Ol\xc3\xa1", "At\xc3\xa9 logo",
                           nullptr, &err);
  BOOST_CHECK_MESSAGE(ok, "smtpSend failed: " << err);
  waitUntil([&] { return mock.completed.load(); });
  BOOST_CHECK(mock.data.find("Content-Type: text/plain; charset=utf-8") != std::string::npos);
  BOOST_CHECK(mock.data.find("Subject: =?UTF-8?B?T2zDoQ==?=") != std::string::npos);
  BOOST_CHECK(mock.data.find("At\xc3\xa9 logo") != std::string::npos);
}

// The name of the attached file comes from a user. A quote is escaped, and a
// line break cannot start a new header or a new part.
BOOST_AUTO_TEST_CASE(Submit_AttachmentNameIsSafeInTheHeader) {
  MockSmtp mock;
  SmtpConfig cfg;
  cfg.host = "127.0.0.1";
  cfg.port = mock.port;
  cfg.from = "relay@ces";
  MailAttachment att;
  att.filename = "a \"b\".txt\r\n\r\n--ces_mime_boundary_a1b2c3d4\r\n\r\nforged";
  att.data = "hi";
  std::string err;
  const bool ok = smtpSend(cfg, "u@example.com", "S", "text", &att, &err);
  BOOST_CHECK_MESSAGE(ok, "smtpSend failed: " << err);
  waitUntil([&] { return mock.completed.load(); });
  BOOST_CHECK(mock.data.find("filename=\"a \\\"b\\\".txt____--ces_mime_boundary_a1b2c3d4____forged\"") !=
              std::string::npos);
  BOOST_CHECK(mock.data.find("\nforged") == std::string::npos);
}

// The writer of a mail puts the date and a new id in it (RFC 5322, 3.6).
BOOST_AUTO_TEST_CASE(Submit_HasADateAndANewId) {
  std::string ids[2];
  for (std::string& id : ids) {
    MockSmtp mock;
    SmtpConfig cfg;
    cfg.host = "127.0.0.1";
    cfg.port = mock.port;
    cfg.from = "relay@ces.example";
    std::string err;
    const bool ok = smtpSend(cfg, "u@example.com", "S", "B", nullptr, &err);
    BOOST_CHECK_MESSAGE(ok, "smtpSend failed: " << err);
    waitUntil([&] { return mock.completed.load(); });
    const std::regex date(
      "\nDate: (Sun|Mon|Tue|Wed|Thu|Fri|Sat), [0-9]{2} [A-Z][a-z]{2} 20[0-9]{2} "
      "[0-9]{2}:[0-9]{2}:[0-9]{2} \\+0000\n");
    const std::regex mid("\nMessage-ID: (<[0-9a-f]{32}@ces\\.example>)\n");
    std::smatch m;
    BOOST_CHECK(std::regex_search(mock.data, date));
    BOOST_REQUIRE(std::regex_search(mock.data, m, mid));
    id = m[1];
  }
  BOOST_CHECK_NE(ids[0], ids[1]);
}

// SMTP allows 998 bytes in a line. A text with a longer one goes out in base64,
// and a line of 998 bytes goes out as it is.
BOOST_AUTO_TEST_CASE(Submit_ALongLineGoesOutInBase64) {
  for (const size_t len : {size_t(998), size_t(999), size_t(5000)}) {
    BOOST_TEST_CONTEXT(len) {
      MockSmtp mock;
      SmtpConfig cfg;
      cfg.host = "127.0.0.1";
      cfg.port = mock.port;
      cfg.from = "relay@ces";
      std::string err;
      const bool ok = smtpSend(cfg, "u@example.com", "S", std::string(len, 'a'),
                               nullptr, &err);
      BOOST_CHECK_MESSAGE(ok, "smtpSend failed: " << err);
      waitUntil([&] { return mock.completed.load(); });
      size_t longest = 0;
      std::istringstream in(mock.data);
      for (std::string l; std::getline(in, l);) longest = std::max(longest, l.size());
      BOOST_CHECK_LE(longest, 998u);
      const bool coded = mock.data.find("Content-Transfer-Encoding: base64") != std::string::npos;
      BOOST_CHECK_EQUAL(coded, len > 998);
      BOOST_CHECK(mock.data.find(coded ? "YWFhYWFh" : "aaaaaa") != std::string::npos);
    }
  }
}

// The text comes from a user. It cannot end its part and start another one.
BOOST_AUTO_TEST_CASE(Submit_ATextCannotAddAPart) {
  MockSmtp mock;
  SmtpConfig cfg;
  cfg.host = "127.0.0.1";
  cfg.port = mock.port;
  cfg.from = "relay@ces";
  MailAttachment att;
  att.filename = "a.txt";
  att.data = "hi";
  std::string err;
  const bool ok = smtpSend(cfg, "u@example.com", "S",
                           "Hi\n--ces_mime_boundary_a1b2c3d4\nContent-Type: text/html\n\n<b>forged</b>",
                           &att, &err);
  BOOST_CHECK_MESSAGE(ok, "smtpSend failed: " << err);
  waitUntil([&] { return mock.completed.load(); });
  std::smatch m;
  BOOST_REQUIRE(std::regex_search(mock.data, m, std::regex("boundary=\"([^\"]+)\"")));
  const std::string line = "\n--" + m[1].str() + "\n";
  size_t parts = 0;
  for (size_t at = 0; (at = mock.data.find(line, at)) != std::string::npos; ++at) ++parts;
  BOOST_CHECK_EQUAL(parts, 2u);   // the text and the file
}

BOOST_AUTO_TEST_SUITE_END()

#endif  // CES_MAIL
