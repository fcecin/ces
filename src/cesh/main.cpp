#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <thread>
#include <fstream>
#include <filesystem>
#include <iostream>
#include <iomanip>
#include <limits>
#include <sstream>
#include <string>
#include <vector>

#include <CLI/CLI.hpp>

#include "dial.h"
#include "cesh_run.h"
#include "common.h"
#include "disk_file.h"
#include "rpc/command.h"
#include "bootstrap_command.h"
#include "platform.h"
#include "chat/command.h"
#include "man/command.h"

#include <ces/account.h>
#include <ces/autoexec.h>
#include <ces/cesvm.h>
#include <ces/l2/compute_client.h>
#include <ces/l2/file_client.h>
#include <ces/l2/audit_client.h>
#include <ces/l2/mail_client.h>
#include <ces/l2/think_client.h>
#include <ces/ramfilestore.h>
#include <ces/util/ctrlc.h>
#include <ces/util/log.h>
#include <ces/util/hex.h>
#include <ces/util/resolver.h>
#include <ces/util/fileperm.h>
#include <ces/util/wallet.h>

#include <minx/blog.h>

using namespace ces;

// One `--in` token appended to a byte buffer: "hex:XX" | "file:PATH" | "text:S" | bare text.
// The shared shape for every data-in option (file put, hyle put).
static void appendInToken(ces::Bytes& out, const std::string& s) {
  if (s.rfind("hex:", 0) == 0) {
    ces::Bytes b = ces::parseHex(std::string_view(s).substr(4));
    out.insert(out.end(), b.begin(), b.end());
  } else if (s.rfind("file:", 0) == 0) {
    std::ifstream ifs(s.substr(5), std::ios::binary);
    if (!ifs) throw std::runtime_error("cannot open " + s.substr(5));
    out.insert(out.end(), std::istreambuf_iterator<char>(ifs), std::istreambuf_iterator<char>());
  } else if (s.rfind("text:", 0) == 0) {
    const std::string t = s.substr(5);
    out.insert(out.end(), t.begin(), t.end());
  } else {
    out.insert(out.end(), s.begin(), s.end());
  }
}

// Write `data` to the local file `path`. On a failure, say so and return false.
static bool writeLocalFile(const std::string& path, const ces::Bytes& data) {
  std::ofstream ofs(path, std::ios::binary);
  ofs.write(reinterpret_cast<const char*>(data.data()),
            static_cast<std::streamsize>(data.size()));
  ofs.close();
  if (ofs) return true;
  std::cerr << "Error: cannot write " << path << "\n";
  return false;
}

#ifdef CES_HYLE
// Client-side hyle verbs. Isolated in the shell, guarded by the --hyle build; the CES client
// engine (ceslib) never links hyle. Defines HyleCli + runHyle() in an anonymous namespace.
void print_header(const std::string& title);
void print_field(const std::string& key, const std::string& val);
#include "cesh_hyle.inc"
#endif

// Local UDP bind port for cesh; 0 = auto-assign, allows parallel instances.
constexpr uint16_t CESH_LOCAL_PORT = 0;

// =============================================================================
// HELPER: Formatting (CLI-only)
// =============================================================================

// Silent/pipe mode (-q/--quiet): stdout carries DATA ONLY — raw bytes for
// content fetches, JSON for structured results — with zero human chrome.
// Human messages and errors go to stderr (errors always do, both modes).
// The two human-output helpers below become no-ops in quiet mode, so the
// per-command quiet branches own everything that reaches stdout.
bool g_quiet = false;

void print_header(const std::string& title) {
  if (g_quiet) return;
  std::cout << "\n=== " << title << " ===\n";
}

// After data on stdout: false, with a message, when the disk did not take all of
// it. A small output fails only here, at the flush.
bool dataWritten() {
  std::cout.flush();
  if (std::cout) return true;
  std::cerr << "Error: cannot write the output\n";
  return false;
}

// The same host:port, with the host in any case.
bool sameEndpoint(const std::string& a, const std::string& b) {
  return std::equal(a.begin(), a.end(), b.begin(), b.end(), [](char x, char y) {
    return std::tolower(static_cast<unsigned char>(x)) ==
           std::tolower(static_cast<unsigned char>(y));
  });
}

// A failed connect to one of the server's services, with what the code means
// when a person can do something about it.
void printConnectFailed(const std::string& service, uint8_t rc) {
  std::cerr << "Error: " << service << " connect failed: " << errorString(rc)
            << "\n";
  if (rc == CES_ERROR_PROTO_REJECTED)
    std::cerr << "this server does not run the " << service
              << " service; use a server that runs it\n";
  else if (rc == CES_ERROR_UNREACHABLE)
    std::cerr << "no server answered at that address\n";
  else if (rc == CES_ERROR_INTERNAL)
    std::cerr << "the server at the rpc port has another key than expected, or its"
                 " answer is not valid; nothing was done\n";
}

// A payment that got no reply can have taken place: the reply can be lost, or
// the user stopped the wait. The word "failed" does not say it.
void printOutcomeUnknown(uint8_t rc, const std::string& signer) {
  if (rc != CES_ERROR_TIMEOUT && !(rc == CES_ERROR_INTERNAL && interrupted()))
    return;
  std::cerr << "Hint: no reply came, so the payment can have taken place. Look at the "
               "balance before you send it again: cesh query " << signer << "\n";
}

// The same for a new asset at a random key, which only this process knows.
void printPlaceUnknown(uint8_t rc, const minx::Hash& key) {
  if (rc != CES_ERROR_TIMEOUT && !(rc == CES_ERROR_INTERNAL && interrupted()))
    return;
  std::cerr << "Hint: no reply came, so it can be there, and paid. Look before you run "
               "this again: cesh asset query " << minx::hashToString(key) << "\n";
}

// The server makes no new file at `path` when the name in /f/<name>/ has a space.
void printZoneNameHint(uint8_t rc, const std::string& path) {
  if (rc == CES_ERROR_BAD_NAME && path.rfind("/f/", 0) == 0 &&
      path.find(' ') < path.find('/', 3))
    std::cerr << "Hint: in /f/<name>/, write an underscore for each space of the name\n";
}

// Strip ASCII C0/DEL and UTF-8 C1 (U+0080..U+009F, including 8-bit CSI U+009B)
// control characters before printing remote-controlled strings to a terminal.
std::string termSafe(const std::string& s) {
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size(); ++i) {
    unsigned char c = static_cast<unsigned char>(s[i]);
    if (c == 0xC2 && i + 1 < s.size()) {
      unsigned char c2 = static_cast<unsigned char>(s[i + 1]);
      if (c2 >= 0x80 && c2 <= 0x9F) {
        out.push_back('?');
        ++i;
        continue;
      }
    }
    out.push_back((c < 0x20 || c == 0x7f) ? '?' : static_cast<char>(c));
  }
  return out;
}

void print_field(const std::string& key, const std::string& val) {
  if (g_quiet) return;
  std::cout << std::left << std::setw(16) << (key + ":") << val << "\n";
}

void print_field(const std::string& key, uint64_t val) {
  print_field(key, std::to_string(val));
}

// Print the entries of a KV info reply: a JSON object with --quiet, else a
// header and one field for each entry.
void print_kv_info(const std::string& title,
                   const std::vector<ServerInfoEntry>& entries) {
  if (g_quiet) {
    std::cout << kvInfoJson(entries) << "\n";
  } else {
    print_header(title);
    for (const auto& e : entries)
      print_field(termSafe(e.key), termSafe(e.value));
    std::cout << std::endl;
  }
}

// Log level parsing lives in ces/logutil.h (setupLogger).
// Local wrapper ignores unknown levels (cesh's old behavior) by swallowing
// the exception — we don't want cesh to exit on a typo in --log.
// The allowance of a run with no --allowance. The user's own program can take all,
// and a program of another account nothing.
static uint64_t defaultAllowance(bool known, const HashPrefix& owner,
                                 const KeyPair& user) {
  if (known && owner == Account::getMapKey(user.getPublicKeyAsHash()))
    return std::numeric_limits<uint64_t>::max();
  std::cerr << (known ? "The program belongs to another account"
                      : "The owner of the program is not known")
            << ", so it can take nothing from yours. To let it, give --allowance "
               "with the most that it can take, in raw units.\n";
  return 0;
}

// The same for the program at the asset `program`.
static uint64_t defaultAssetAllowance(CesClient& cc, const Hash& program,
                                      const KeyPair& user) {
  HashPrefix owner{};
  AssetData code{};
  uint16_t days = 0;
  uint32_t price = 0;
  const bool known = cc.queryAsset(program, owner, code, days, price) == CES_OK &&
                     owner != HashPrefix{};
  return defaultAllowance(known, owner, user);
}

static void setup_logger(const std::string& logLevel) {
  try { ces::setupLogger(logLevel); } catch (...) { /* tolerate */ }
}

// CLI11 reads a number as C does, so a zero in front makes it octal, and
// `transfer bob 0100` pays 64. A number of cesh is decimal, or hex with 0x. So
// each number option of `app` and of its subcommands drops these zeros first.
static void readNumbersAsDecimal(CLI::App& app) {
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

// CLI11 reads a word such as [10,20] as a list. It takes the brackets off, and cuts the
// word at its commas. In the form [[1100,,2200]] the word stays whole.
static std::string wholeWord(std::string_view word) {
  if (word.size() < 2 || word.front() != '[' || word.back() != ']') return std::string(word);
  std::string out = "[[";
  for (const char c : word.substr(1, word.size() - 2)) out.append(2, c);
  return out + "]]";
}

// =============================================================================
// ceshRun: one cesh command. main() (cesh_main.cpp) calls it once; cesh chat
// calls it again for each command (cesh_run.h).
// =============================================================================

int ceshRun(int argc, char* argv[]) {
  g_quiet = false;   // a second run in the same process starts clean
  blog::enable("minx");
  blog::enable("powengine");

#ifndef CES_GIT_HASH
#define CES_GIT_HASH "unknown"
#endif
  CLI::App app{"cesh - CES shell client"};
  app.set_version_flag("--version", std::string(CES_GIT_HASH));
  app.require_subcommand(0, 1);
  app.fallthrough();
  app.set_help_all_flag("--help-all", "Show all help including global options");

  // ---- Global options ----

  std::string logLevel = "warning";
  const std::string defaultServerEndpoint =
    "localhost:" + std::to_string(ces::DEFAULT_PORT);
  std::string server_arg = defaultServerEndpoint;
  std::string proxy_arg;
  std::string actor_arg;
  std::string wallet_read_arg, wallet_save_arg;
  uint16_t clientPort = CESH_LOCAL_PORT;
  bool cacheOnly = false;
  bool opt_secp = false;

  app
    .add_option("-l,--log", logLevel,
                "Log level ([t]race, [d]ebug, [i]nfo, [w]arning, [e]rror, "
                "[f]atal)")
    ->default_val("warning");

  app
    .add_option("--server", server_arg,
                "Server endpoint (host:port)")
    ->default_val(defaultServerEndpoint);

  int tries_arg = 3;
  app.add_option("--tries", tries_arg, "Number of send attempts (1-16)")
    ->default_val(3)->check(CLI::Range(1, 16));

  // Hidden, for the tests: the wait for each answer of the main port, in ms.
  int reply_ms = 0;
  app.add_option("--test-reply-ms", reply_ms)->group("");

  app.add_option("--port", clientPort, "Local UDP port")
    ->default_val(CESH_LOCAL_PORT);

  app.add_option("--proxy", proxy_arg,
                 "TCP proxy endpoint (host:port). Overrides --server.");

  uint16_t rpcPort_arg = 0;
  app.add_option("--rpc-port", rpcPort_arg,
                 "Server's CesPlex UDP port, for file, compute, think, mail, audit "
                 "and dial (default: the port that the server announces)");

  std::string server_key_arg;
  app.add_option("--server-key", server_key_arg,
                 "Server's 32-byte public key (hex) for response-sig "
                 "verification. If omitted, the key is taken from the free "
                 "handshake — no paid server-info query.");

  app.add_option("-a,--actor", actor_arg,
                 "Acting account (pubkey hex or @index)");

  app
    .add_option("-r,--wallet", wallet_read_arg,
                "Load wallet from file")
    ->expected(0, 1);

  app.add_flag("--secp", opt_secp, "Use secp256k1 for key gen/import");

  app.add_flag("-c,--cache-only", cacheOnly, "Lightweight PoW engine (slow)");

  // Hidden: parse the command line and stop. cesh chat checks a command with it
  // before it asks the user to approve the command.
  bool parse_only = false;
  app.add_flag("--parse-only", parse_only, "Parse the command line and stop")->group("");
  app.add_flag("-q,--quiet", g_quiet,
               "Silent/pipe mode: stdout is data only (raw bytes or JSON), "
               "no human messages; errors still go to stderr");

  // ---- Subcommand: keys ----

  auto* cmd_keys = app.add_subcommand("keys", "Key management");
  cmd_keys->require_subcommand(0, 1);
  cmd_keys->fallthrough();

  int gen_count = 1;
  auto* cmd_keys_gen =
    cmd_keys->add_subcommand("gen", "Generate new keys");
  cmd_keys_gen->add_option("count", gen_count, "Number of keys")
    ->default_val(1);
  cmd_keys_gen
    ->add_option("-w,--save", wallet_save_arg, "Save wallet after generating")
    ->expected(0, 1);

  bool keys_show_public = false;
  bool keys_show_secrets = false;
  auto* cmd_keys_list =
    cmd_keys->add_subcommand("list", "List wallet keys");
  cmd_keys_list->add_flag("-p,--public", keys_show_public,
                          "Include public keys");
  cmd_keys_list->add_flag("-s,--secrets", keys_show_secrets,
                          "Print full private keys (masked by default)");

  std::string keys_add_arg;
  auto* cmd_keys_add =
    cmd_keys->add_subcommand("add", "Add existing private key");
  cmd_keys_add->add_option("key", keys_add_arg, "Private key hex")->required();
  cmd_keys_add
    ->add_option("-w,--save", wallet_save_arg, "Save wallet after adding")
    ->expected(0, 1);

  cmd_keys->add_subcommand("export", "Print CESH_WALLET export command");

  // ---- Subcommand: query ----

  std::string query_account_arg;
  auto* cmd_query = app.add_subcommand("query", "Unsigned account query");
  cmd_query->add_option("account", query_account_arg, "Account: a key, @index, or a key name")
    ->required();

  // ---- Subcommand: squery ----

  std::string squery_account_arg;
  auto* cmd_squery =
    app.add_subcommand("squery", "Signed account query (paid)");
  cmd_squery
    ->add_option("account", squery_account_arg, "Account: a key, @index, or a key name")
    ->required();

  // ---- Subcommand: transfer ----

  std::string transfer_dest_arg;
  uint64_t transfer_amount_arg = 0;
  bool transfer_open = false;
  auto* cmd_transfer = app.add_subcommand("transfer", "Transfer funds (safe: fails if dest not found)");
  cmd_transfer->add_option("dest", transfer_dest_arg, "Destination: a key, @index, or a key name")
    ->required();
  cmd_transfer->add_option("amount", transfer_amount_arg,
                           "Amount in raw units (1 credit = 100000000 raw)")
    ->required();
  cmd_transfer->add_flag("--open", transfer_open,
                         "Auto-create destination account if not found");

  uint64_t payment_amount_arg = 0;
  int payment_days_arg = 1;
  std::string payment_dest_arg;
  auto* cmd_payment = app.add_subcommand("payment",
    "Open a bill: a payment account that waits for one transfer of the exact"
    " amount (you pay the fees, the payer brings the amount)");
  cmd_payment->add_option("dest", payment_dest_arg, "Destination key or @index")
    ->required();
  cmd_payment->add_option("amount", payment_amount_arg,
                          "Amount in raw units (1 credit = 100000000 raw)")
    ->required();
  // One byte on the wire.
  cmd_payment->add_option("--days", payment_days_arg, "Payment days (at most 255)")
    ->default_val(1)->check(CLI::Range(0, 255));

  std::string cross_dest_arg, cross_server_arg;
  uint64_t cross_amount_arg = 0;
  auto* cmd_cross = app.add_subcommand("cross",
    "Cross-server transfer (send to a key on a peer server; it costs about 0.02"
    " credits at the default fees)");
  cmd_cross->add_option("dest", cross_dest_arg, "Destination key or @index")
    ->required();
  cmd_cross->add_option("amount", cross_amount_arg,
                        "Amount in raw units (1 credit = 100000000 raw)")
    ->required();
  cmd_cross->add_option("server", cross_server_arg,
    "Destination server address (host:port)")->required();

  // ---- Subcommand: keyname ----

  std::string keyname_name_arg, keyname_key_arg;
  auto* cmd_keyname = app.add_subcommand(
    "keyname", "Key name registry (a registered name gates /f/<name>/)");
  cmd_keyname->require_subcommand(0, 1);
  cmd_keyname->fallthrough();
  auto* cmd_kn_register = cmd_keyname->add_subcommand(
    "register", "Bind the actor key to a name (signed; spaces=underscores)");
  cmd_kn_register->add_option("name", keyname_name_arg,
                              "Name (1..32 bytes, UTF-8)")->required();
  auto* cmd_kn_clear = cmd_keyname->add_subcommand(
    "clear", "Erase the actor key's name (signed)");
  auto* cmd_kn_query = cmd_keyname->add_subcommand(
    "query", "Name bound to a key (unsigned/free)");
  cmd_kn_query->add_option("key", keyname_key_arg, "Account key or @index")
    ->required();
  auto* cmd_kn_resolve = cmd_keyname->add_subcommand(
    "resolve", "Key bound to a name (unsigned/free)");
  cmd_kn_resolve->add_option("name", keyname_name_arg, "Name")->required();
  auto* cmd_kn_sresolve = cmd_keyname->add_subcommand(
    "sresolve", "Key bound to a name (signed/paid)");
  cmd_kn_sresolve->add_option("name", keyname_name_arg, "Name")->required();

  // ---- Subcommand: gossip ----

  std::string gossip_msg_arg, gossip_dest_arg;
  uint64_t gossip_budget_arg = 0;
  auto* cmd_gossip = app.add_subcommand(
    "gossip", "Flood a message across the server mesh (paid per hop)");
  cmd_gossip->add_option("msg", gossip_msg_arg,
                         "Message text (at most 1024 bytes)")->required();
  cmd_gossip->add_option("budget", gossip_budget_arg,
    "Propagation budget in raw units (1 credit = 100000000 raw). Each hop takes "
    "its fee from it, so give at least the fee of a transfer")->required();
  cmd_gossip->add_option("dest", gossip_dest_arg,
    "Target server pubkey (64-hex); omit = broadcast to all");

  // ---- Subcommand: server-info ----

  auto* cmd_sinfo =
    app.add_subcommand("server-info", "Query extended server info (paid)");

  // ---- Subcommand: builtin-info (signed/paid) ----
  std::string binfo_name;
  auto* cmd_binfo = app.add_subcommand(
    "builtin-info", "Query the info of one builtin, such as its prices (paid)");
  cmd_binfo->add_option("name", binfo_name,
    "A name from the `builtin` list of server-info, such as file")->required();

  // ---- Subcommand: peer-info (unsigned, no actor needed) ----

  auto* cmd_peer_info = app.add_subcommand(
    "peer-info", "Read a server's peer-table slot (unsigned/free)");
  uint16_t peer_info_id_arg = 0;
  std::string peer_info_server_arg;
  cmd_peer_info->add_option("id", peer_info_id_arg, "Peer-table slot index")
    ->required();
  cmd_peer_info->add_option("server", peer_info_server_arg,
                            "Server endpoint (host:port)")->required();

  // ---- Subcommand: ping (unsigned, no actor needed) ----

  auto* cmd_ping = app.add_subcommand(
    "ping", "Connect and print server MINX+CES handshake info");

  // ---- Subcommand: mine ----

  auto* cmd_mine = app.add_subcommand("mine", "Mining mode");
  uint32_t mine_threads_arg = 1;
  cmd_mine->add_option("-t,--threads", mine_threads_arg,
                       "Number of RandomX hashing threads (default 1; "
                       "values >hardware_concurrency are clamped)");

  // ---- Subcommand: asset ----

  auto* cmd_asset = app.add_subcommand("asset", "Asset operations");
  cmd_asset->require_subcommand(0, 1);

  std::string asset_id_arg, asset_content_arg, asset_hexcontent_arg, asset_target_arg;
  uint16_t asset_days_arg = 0;
  uint32_t asset_range_count_arg = 0;
  std::string asset_range_prefix_arg;
  uint64_t asset_price_arg = 0;
  uint64_t asset_buy_amount_arg = 0;

  bool asset_private_arg = false;
  bool asset_immutable_arg = false;
  bool asset_owner_pays_arg = false;
  auto* cmd_ac = cmd_asset->add_subcommand("create", "Create asset");
  cmd_ac->add_option("id", asset_id_arg, "Asset ID or name")->required();
  cmd_ac->add_option("--content", asset_content_arg,
                     "Content (text string; 64 hex characters are stored as 32 bytes)");
  cmd_ac->add_option("--hexcontent", asset_hexcontent_arg, "Content (hex bytes)");
  cmd_ac->add_option("--days", asset_days_arg, "Days to fund")->required();
  cmd_ac->add_flag("--private", asset_private_arg, "Make asset private (content hidden from non-owner)");
  cmd_ac->add_flag("--immutable", asset_immutable_arg, "Seal content forever (cannot be updated; owner/price/funding still mutable)");
  cmd_ac->add_flag("--owner-pays", asset_owner_pays_arg, "Auto-fund daily rent from the owner account once prepaid days run out");

  auto* cmd_arg = cmd_asset->add_subcommand("range", "Atomically create N account-owned cells at a prefix");
  cmd_arg->add_option("count", asset_range_count_arg, "Number of cells")->required();
  cmd_arg->add_option("--days", asset_days_arg, "Days to fund")->required();
  cmd_arg->add_option("--prefix", asset_range_prefix_arg, "24-byte prefix hex (default: random)");

  auto* cmd_au = cmd_asset->add_subcommand("update", "Full asset update");
  cmd_au->add_option("id", asset_id_arg, "Asset ID or name")->required();
  cmd_au->add_option("--content", asset_content_arg,
                     "Content (text string; 64 hex characters are stored as 32 bytes)");
  cmd_au->add_option("--hexcontent", asset_hexcontent_arg, "Content (hex bytes)");
  cmd_au->add_option("--price", asset_price_arg, "Price in whole credits (0=not for sale)");
  cmd_au->add_option("--target", asset_target_arg, "New owner (key or @index)");

  auto* cmd_am =
    cmd_asset->add_subcommand("meta", "Update asset metadata only");
  cmd_am->add_option("id", asset_id_arg, "Asset ID or name")->required();
  cmd_am->add_option("--price", asset_price_arg, "Price in whole credits (0=not for sale)");
  cmd_am->add_option("--target", asset_target_arg, "New owner (key or @index)");

  bool asset_owner_pays_off = false;
  auto* cmd_aop =
    cmd_asset->add_subcommand("owner-pays", "Toggle the owner-pays (auto-fund) bit (owner only)");
  cmd_aop->add_option("id", asset_id_arg, "Asset ID or name")->required();
  cmd_aop->add_flag("--off", asset_owner_pays_off, "Clear the bit (default: set it on)");

  auto* cmd_af =
    cmd_asset->add_subcommand("fast", "Fast content-only update (in memory: a "
                                      "crash before the next snapshot loses it)");
  cmd_af->add_option("id", asset_id_arg, "Asset ID or name")->required();
  cmd_af->add_option("--content", asset_content_arg,
                     "Content (text string; 64 hex characters are stored as 32 bytes)");
  cmd_af->add_option("--hexcontent", asset_hexcontent_arg, "Content (hex bytes)");

  auto* cmd_afd = cmd_asset->add_subcommand("fund", "Fund asset");
  cmd_afd->add_option("id", asset_id_arg, "Asset ID or name")->required();
  cmd_afd->add_option("--days", asset_days_arg, "Days to add")->required();

  auto* cmd_ab = cmd_asset->add_subcommand("buy", "Buy asset");
  cmd_ab->add_option("id", asset_id_arg, "Asset ID or name")->required();
  cmd_ab->add_option("--amount", asset_buy_amount_arg, "Max price in whole credits")->required();

  auto* cmd_ag = cmd_asset->add_subcommand("give", "Give asset to new owner");
  cmd_ag->add_option("id", asset_id_arg, "Asset ID or name")->required();
  cmd_ag->add_option("--target", asset_target_arg, "New owner (key or @index)")
    ->required();

  std::string asset_run_input_arg;
  uint64_t asset_run_budget_arg = 0;
  uint64_t asset_run_allowance_arg = 0;
  bool asset_run_nonceless = false;
  auto* cmd_ar = cmd_asset->add_subcommand("run", "Execute asset bytecode (VM)");
  cmd_ar->add_option("id", asset_id_arg, "Asset ID or name")->required();
  cmd_ar->add_option("--budget", asset_run_budget_arg,
                     "Gas budget in raw units (1 credit = 100000000 raw)")
    ->required();
  cmd_ar->add_option("--allowance", asset_run_allowance_arg,
                    "The most that the program can take from your account, in raw "
                    "units, besides the budget (default: no limit for a program of "
                    "yours, and 0 for one of another account). Programs read this as their "
                    "spend budget via io[CESVM_IO_ALLOWANCE]; e.g. "
                    "/b/dice uses it as the bet amount.");
  cmd_ar->add_option("--input", asset_run_input_arg,
                     "Input data (hex string, at most 1024 bytes)");
  cmd_ar->add_flag("--nonceless", asset_run_nonceless, "Use auto-nonce (no sequential nonce)");

  std::string bundle_dir_arg;
  auto* cmd_adb = cmd_asset->add_subcommand(
    "deploy-bundle",
    "Deploy a cesc --bundle directory: create every chunk and key-table "
    "asset at its manifest key, then the boot loader under <id>. "
    "Chunk/table keys are content-derived, so a re-deploy of the same "
    "bundle reuses the assets already on the ledger.");
  cmd_adb->add_option("id", asset_id_arg, "Boot asset ID or name")->required();
  cmd_adb->add_option("dir", bundle_dir_arg,
                      "Bundle directory (contains manifest.txt)")->required();
  cmd_adb->add_option("--days", asset_days_arg,
                      "Days to fund each created asset")->required();

  auto* cmd_aq = cmd_asset->add_subcommand("query", "Unsigned asset query");
  cmd_aq->add_option("id", asset_id_arg, "Asset ID or name")->required();

  auto* cmd_asq =
    cmd_asset->add_subcommand("squery", "Signed asset query (paid)");
  cmd_asq->add_option("id", asset_id_arg, "Asset ID or name")->required();

  // ---- Subcommand: alias (L1 account sidecar) ----
  // Raw byte access to the value image (owner|editor|op|content); cesh does
  // not interpret the structure.
  auto* cmd_alias =
    app.add_subcommand("alias", "Account alias (L1 dependable sidecar)");
  cmd_alias->require_subcommand(0, 1);
  uint32_t alias_id_arg = 0;
  uint16_t alias_offset_arg = 0;
  uint16_t alias_length_arg = ces::ALIAS_VALUE_BYTES;
  std::string alias_content_arg, alias_hexcontent_arg;

  auto* cmd_alias_write =
    cmd_alias->add_subcommand(
      "write", "Patch bytes into an alias's value image (signed)");
  cmd_alias_write->add_option("offset", alias_offset_arg, "Image byte offset")
    ->required();
  cmd_alias_write->add_option("--id", alias_id_arg,
                              "Target alias id (default 0 = my own; "
                              "created on first use)");
  cmd_alias_write->add_option("--content", alias_content_arg,
                              "Patch bytes (text)");
  cmd_alias_write->add_option("--hexcontent", alias_hexcontent_arg,
                              "Patch bytes (hex)");

  auto* cmd_alias_rm =
    cmd_alias->add_subcommand("rm", "Delete this account's alias");

  std::string alias_run_input_arg;
  uint64_t alias_run_budget_arg = 0;
  uint64_t alias_run_allowance_arg = 0;
  bool alias_run_nonceless = false;
  auto* cmd_alias_run =
    cmd_alias->add_subcommand(
      "run", "Execute an alias's inline program (op = INLINE_PROGRAM)");
  cmd_alias_run->add_option("id", alias_id_arg, "Alias id")->required();
  cmd_alias_run->add_option("--budget", alias_run_budget_arg,
                            "Gas budget in raw units (1 credit = 100000000"
                            " raw)")->required();
  cmd_alias_run->add_option("--allowance", alias_run_allowance_arg,
                            "The most that the program can take from your account, "
                            "in raw units, besides the budget (default: no limit for "
                            "an alias of yours, and 0 for one of another account)");
  cmd_alias_run->add_option("--input", alias_run_input_arg,
                            "Input data (hex string, at most 1024 bytes)");
  cmd_alias_run->add_flag("--nonceless", alias_run_nonceless,
                          "Use auto-nonce (no sequential nonce)");

  auto* cmd_alias_read =
    cmd_alias->add_subcommand(
      "read", "Read a byte window of an alias's value image (unsigned)");
  cmd_alias_read->add_option("id", alias_id_arg, "Alias id")->required();
  cmd_alias_read->add_option("offset", alias_offset_arg,
                             "Image byte offset (default 0)");
  cmd_alias_read->add_option("length", alias_length_arg,
                             "Bytes to read (default: offset to end of image)");

  // ---- ramfile subcommands ----
  // In-ledger RAM-backed asset-chain file API (L1) — distinct from the
  // `file` command's L2 disk-backed store on rpc_port. Suited to small
  // VM-reachable files, not host-scale storage.
  auto* cmd_file = app.add_subcommand(
    "ramfile", "RAM-backed file storage (asset-chain, L1)");
  cmd_file->require_subcommand(1);

  std::string file_key_arg, file_path_arg, file_meta_arg;
  uint16_t file_days_arg = 30;

  // Composable data buffer: --in appends each token in CLI order (text/hex:/file:).
  ces::Bytes file_composed_data;
  std::string file_in_arg; // CLI11 target
  auto inAppender = [&](const std::string& s) { appendInToken(file_composed_data, s); };

  auto* cmd_fp = cmd_file->add_subcommand("put", "Upload file");
  cmd_fp->add_option("key", file_key_arg, "File key (asset name)")->required();
  cmd_fp->add_option("--in", file_in_arg, "Data (repeatable): text, text:T, hex:XX, file:path")
    ->each(inAppender)->take_all();
  cmd_fp->add_option("--days", file_days_arg, "Days to fund (default 30)");
  cmd_fp->add_option("--meta", file_meta_arg, "Metadata string (up to 121 bytes)");

  auto* cmd_ft = cmd_file->add_subcommand("touch", "Create empty file");
  cmd_ft->add_option("key", file_key_arg, "File key (asset name)")->required();
  cmd_ft->add_option("--days", file_days_arg, "Days to fund (default 30)");
  cmd_ft->add_option("--meta", file_meta_arg, "Metadata string");

  auto* cmd_fg = cmd_file->add_subcommand("get", "Download file");
  cmd_fg->add_option("key", file_key_arg, "File key (asset name)")->required();
  cmd_fg->add_option("path", file_path_arg, "Local file path")->required();

  auto* cmd_fi = cmd_file->add_subcommand("info", "Show file metadata");
  cmd_fi->add_option("key", file_key_arg, "File key (asset name)")->required();

  auto* cmd_fs = cmd_file->add_subcommand("scan", "Scan chain and write .scan file");
  cmd_fs->add_option("key", file_key_arg, "File key (asset name)")->required();

  std::string file_outfile_arg;
  uint64_t file_offset_arg = 0, file_length_arg = 0;
  bool file_hex_output = false;

  auto* cmd_fr = cmd_file->add_subcommand("read", "Read bytes at offset (requires .scan)");
  cmd_fr->add_option("key", file_key_arg, "File key (asset name)")->required();
  cmd_fr->add_option("--offset", file_offset_arg, "Byte offset (default 0)");
  cmd_fr->add_option("--length", file_length_arg, "Bytes to read (0=all from offset)");
  cmd_fr->add_option("--out", file_outfile_arg, "Output file (default: stdout)");
  cmd_fr->add_flag("--hex", file_hex_output, "Output as hex string");

  auto* cmd_fw = cmd_file->add_subcommand("write", "Write bytes at offset (requires .scan)");
  cmd_fw->add_option("key", file_key_arg, "File key (asset name)")->required();
  cmd_fw->add_option("--offset", file_offset_arg, "Byte offset")->required();
  cmd_fw->add_option("--in", file_in_arg, "Data (repeatable): text, text:T, hex:XX, file:path")
    ->each(inAppender)->take_all();

  auto* cmd_fa = cmd_file->add_subcommand("append", "Append data to file (requires .scan)");
  cmd_fa->add_option("key", file_key_arg, "File key (asset name)")->required();
  cmd_fa->add_option("--in", file_in_arg, "Data (repeatable): text, text:T, hex:XX, file:path")
    ->each(inAppender)->take_all();
  cmd_fa->add_option("--days", file_days_arg, "Days for new chunks (default 30)");

  uint64_t file_newsize_arg = 0;
  auto* cmd_fz = cmd_file->add_subcommand("resize", "Resize file (requires .scan)");
  cmd_fz->add_option("key", file_key_arg, "File key (asset name)")->required();
  cmd_fz->add_option("size", file_newsize_arg, "New size in bytes")->required();
  cmd_fz->add_option("--days", file_days_arg, "Days for new chunks if extending");

  auto* cmd_fh = cmd_file->add_subcommand("rehash", "Recompute SHA256 after writes");
  cmd_fh->add_option("key", file_key_arg, "File key (asset name)")->required();

  auto* cmd_ff = cmd_file->add_subcommand("fund", "Extend all chunks (requires .scan)");
  cmd_ff->add_option("key", file_key_arg, "File key (asset name)")->required();
  cmd_ff->add_option("--days", file_days_arg, "Days to add (default 30)");

  // ---- file subcommands (L2 disk-backed file store over CesPlex) ----
  auto* cmd_dfile = app.add_subcommand(
    "file", "Disk-backed file storage (L2, via --rpc-port)");
  cmd_dfile->require_subcommand(1);

  std::string df_local_arg, df_remote_arg;
  uint64_t df_deposit_arg = 0;
  uint64_t df_amount_arg = 0;
  uint64_t df_target_arg = 0;
  uint64_t df_price_arg = 0;

  auto* cmd_dfp = cmd_dfile->add_subcommand("put", "Upload a file");
  cmd_dfp->add_option("local", df_local_arg,
                      "Local file path ('-' = stdin)")->required();
  cmd_dfp->add_option("remote", df_remote_arg,
                      "Remote path (starts with /h/, /f/, or /p/ — or bare "
                      "name, auto-prepended with /h/<signer>/)")->required();
  cmd_dfp->add_option("--deposit", df_deposit_arg,
                      "Deposit into the file's balance, in raw units "
                      "(1 credit = 100000000 raw). "
                      "On CREATE: defaults to the write cost and two times the "
                      "15-min rent (one is burned, one stays). "
                      "On re-upload of an existing file: always added as a "
                      "top-up DEPOSIT.");

  auto* cmd_dfg = cmd_dfile->add_subcommand("get", "Download a file");
  cmd_dfg->add_option("remote", df_remote_arg, "Remote path")->required();
  cmd_dfg->add_option("local", df_local_arg,
                      "Local destination path ('-' or omit = stdout)");
  uint64_t df_max_price_arg = std::numeric_limits<uint64_t>::max();
  cmd_dfg->add_option("--max-price", df_max_price_arg,
                      "Refuse a file that costs more for each KB, in raw units "
                      "(1 credit = 100000000 raw)");

  auto* cmd_dfs = cmd_dfile->add_subcommand("stat", "Show file metadata");
  cmd_dfs->add_option("remote", df_remote_arg, "Remote path")->required();

  auto* cmd_dfrm = cmd_dfile->add_subcommand("rm", "Delete a file (owner only)");
  cmd_dfrm->add_option("remote", df_remote_arg, "Remote path")->required();

  auto* cmd_dfd = cmd_dfile->add_subcommand(
    "deposit", "Credit a file's balance");
  cmd_dfd->add_option("remote", df_remote_arg, "Remote path")->required();
  cmd_dfd->add_option("amount", df_amount_arg,
                      "Amount in raw units (1 credit = 100000000 raw)")->required();
  auto* opt_dftarget = cmd_dfd->add_option(
    "--target", df_target_arg,
    "Top up only the gap up to this target balance in raw units (capped at amount)");

  auto* cmd_dfseal = cmd_dfile->add_subcommand(
    "seal", "Atomically promote a flat staging file to ownerless /p/cas/<sha256>");
  cmd_dfseal->add_option("remote", df_remote_arg, "Staging remote path")->required();

  auto* cmd_dfw = cmd_dfile->add_subcommand(
    "withdraw", "Withdraw from a file's balance (owner only)");
  cmd_dfw->add_option("remote", df_remote_arg, "Remote path")->required();
  cmd_dfw->add_option("amount", df_amount_arg,
                      "Amount in raw units (1 credit = 100000000 raw)")->required();

  auto* cmd_dfsp = cmd_dfile->add_subcommand(
    "set-price", "Set per-kilobyte read price (owner only)");
  cmd_dfsp->add_option("remote", df_remote_arg, "Remote path")->required();
  cmd_dfsp->add_option("price", df_price_arg,
                       "Price of 1024 bytes in raw units (1 credit = 100000000 raw)")
    ->required();

  // ---- compute subcommands (L2 compute, via --rpc-port) ----
  auto* cmd_compute = app.add_subcommand(
    "compute", "Lua program instances (L2, via --rpc-port)");
  cmd_compute->footer("Launch, kill, list and stat program instances, and make paid calls to them.");
  cmd_compute->require_subcommand(1);

  std::string compute_path_arg;
  uint64_t compute_pid_arg = 0;
  uint64_t compute_value_arg = 0;
  // Composable memo buffer for `compute call` (--in appends in CLI order).
  ces::Bytes compute_memo_data;
  std::string compute_in_arg;
  auto computeInAppender = [&](const std::string& s) {
    appendInToken(compute_memo_data, s);
  };
  // Reply output: raw to stdout, --out <file> (binary-safe), or --hex.
  std::string compute_out_arg;
  bool compute_hex_output = false;

  auto* cmd_clau = cmd_compute->add_subcommand(
    "launch", "Launch a fresh instance of the source file. Mints a new "
              "pid every call — multiple instances per source "
              "are allowed up to the server's compute_max_instances cap.");
  cmd_clau->add_option("remote", compute_path_arg,
                       "Source file path (/h/<hex>/…, /f/<name>/…, /p/…)")
    ->required();

  auto* cmd_ckil = cmd_compute->add_subcommand(
    "kill", "SIGKILL a running instance (owner only)");
  cmd_ckil->add_option("pid", compute_pid_arg,
                       "pid returned from launch")->required();

  auto* cmd_cps = cmd_compute->add_subcommand(
    "ps", "List running instances owned by the signer");

  auto* cmd_cst = cmd_compute->add_subcommand(
    "stat", "Show status of an instance by pid (any signer)");
  cmd_cst->add_option("pid", compute_pid_arg,
                      "pid returned from launch")->required();

  auto* cmd_cinst = cmd_compute->add_subcommand(
    "instances",
    "List running pids for a given source path. Public — no "
    "owner check; useful for discovering services like /s/chat.lua. "
    "Prints one numeric pid per line on stdout (empty output = none).");
  cmd_cinst->add_option("remote", compute_path_arg,
                        "Source file path (/h/<hex>/…, /f/<name>/…, "
                        "/p/…, or /s/…)")->required();

  auto* cmd_ccall = cmd_compute->add_subcommand(
    "call",
    "Paid call into a running instance or named Compute Service's on_l2call. "
    "Accepts either a numeric pid or a service target (e.g. lobby@alice, "
    "@alice/lobby, coolchat, /h/.../lobby). Auto-wakes wake_on_call services. "
    "A pid is good for one run only: after a restart of the server it can name "
    "another program, which keeps the payment.");
  std::string compute_call_target_arg;
  cmd_ccall->add_option("target", compute_call_target_arg,
                        "Numeric pid or service target (e.g. lobby@alice)")->required();
  cmd_ccall->add_option("value", compute_value_arg,
                        "Amount to pay in raw units (1 credit = 100000000 raw; may be 0)")
    ->required();
  cmd_ccall->add_option("--in", compute_in_arg,
                        "Memo (repeatable): text, text:T, hex:XX, file:path")
    ->each(computeInAppender)->take_all();
  cmd_ccall->add_option("--out", compute_out_arg,
                        "Write reply bytes to file (default: stdout)");
  cmd_ccall->add_flag("--hex", compute_hex_output, "Print reply as hex string");

  // ---- compute service subcommands (permanent durable services) ----
  auto* cmd_csvc = cmd_compute->add_subcommand(
    "service", "Permanent Compute Services (durable KV + wallet + stable name)");
  cmd_csvc->require_subcommand(1);

  std::string svc_target_arg;
  std::string svc_code_arg;
  std::string svc_sha256_arg;
  std::string svc_wake_arg;
  std::string svc_tier_arg;
  uint64_t svc_deposit_arg = 0;
  uint32_t svc_idle_sleep_arg = 600;
  uint64_t svc_mem_max_arg = 0;
  bool svc_pin_flag = false;
  bool svc_unpin_flag = false;
  bool svc_start_flag = false;
  bool svc_restart_flag = false;
  bool svc_no_restart_flag = false;

  auto* cmd_csvc_create = cmd_csvc->add_subcommand(
    "create", "Create a permanent Compute Service bound to a Lua code file");
  cmd_csvc_create->add_option("service", svc_target_arg,
      "Service path or shorthand (e.g. lobby@alice, @alice/lobby, /h/<hex>/lobby)")
    ->required();
  cmd_csvc_create->add_option("--code", svc_code_arg,
      "Code image path (e.g. /p/chat.lua or @alice/chat.lua)")->required();
  cmd_csvc_create->add_option("--deposit", svc_deposit_arg,
      "Initial credits deposited into the service wallet (raw units)");
  cmd_csvc_create->add_option("--wake", svc_wake_arg,
      "Wake policy: wake_on_call (default; a call starts it, and it sleeps when idle) "
      "or manual (runs from `service start` to `service stop`; after a restart of the "
      "server it starts again and pays its start fee again)");
  cmd_csvc_create->add_option("--idle-sleep", svc_idle_sleep_arg,
      "Idle seconds before wake_on_call auto-hibernates (default: 600)");
  cmd_csvc_create->add_option("--tier", svc_tier_arg,
      "Execution tier: micro, dedicated (default: micro)");
  cmd_csvc_create->add_option("--mem-max", svc_mem_max_arg,
      "Max RAM ceiling in bytes (0 = server default). The dedicated tier uses "
      "at least 64 MiB, because the runtime counts there too");
  cmd_csvc_create->add_option("--sha256", svc_sha256_arg,
      "Explicit 64-hex SHA-256 pin for the code image");
  cmd_csvc_create->add_flag("--pin", svc_pin_flag,
      "Pin to the code image's current SHA-256");
  cmd_csvc_create->add_flag("--unpin", svc_unpin_flag,
      "Opt out of automatic SHA-256 pinning for foreign code");
  cmd_csvc_create->add_flag("--start", svc_start_flag,
      "Start the service immediately after creation");

  auto* cmd_csvc_resolve = cmd_csvc->add_subcommand(
    "resolve", "Resolve a service target to live path, state, pid, and ports (public)");
  cmd_csvc_resolve->add_option("target", svc_target_arg,
      "Service target (lobby@alice, @alice/lobby, coolchat, /h/..., /s/...)")->required();

  auto* cmd_csvc_upgrade = cmd_csvc->add_subcommand(
    "upgrade", "Upgrade a service's code binding or SHA-256 pin (preserves KV & wallet)");
  cmd_csvc_upgrade->add_option("target", svc_target_arg, "Service target")->required();
  cmd_csvc_upgrade->add_option("--code", svc_code_arg, "New code image path");
  cmd_csvc_upgrade->add_option("--sha256", svc_sha256_arg, "Explicit 64-hex SHA-256 pin");
  cmd_csvc_upgrade->add_flag("--pin", svc_pin_flag, "Pin to current code SHA-256");
  cmd_csvc_upgrade->add_flag("--unpin", svc_unpin_flag, "Clear code SHA-256 pin");
  cmd_csvc_upgrade->add_flag("--no-restart", svc_no_restart_flag,
      "Do not restart a live activation after upgrading");

  auto* cmd_csvc_policy = cmd_csvc->add_subcommand(
    "policy", "Update a service's wake policy, idle sleep, tier, or memory cap");
  cmd_csvc_policy->add_option("target", svc_target_arg, "Service target")->required();
  cmd_csvc_policy->add_option("--wake", svc_wake_arg,
      "Wake policy: manual, wake_on_call");
  cmd_csvc_policy->add_option("--idle-sleep", svc_idle_sleep_arg,
      "Idle seconds before wake_on_call auto-hibernates");
  cmd_csvc_policy->add_option("--tier", svc_tier_arg,
      "Execution tier: micro, dedicated");
  cmd_csvc_policy->add_option("--mem-max", svc_mem_max_arg,
      "Max RAM ceiling in bytes (0 = server default). The dedicated tier uses "
      "at least 64 MiB, because the runtime counts there too");
  cmd_csvc_policy->add_flag("--restart", svc_restart_flag,
      "Restart a running activation to apply tier/mem changes immediately");

  auto* cmd_csvc_start = cmd_csvc->add_subcommand(
    "start", "Idempotently start a service's singleton activation");
  cmd_csvc_start->add_option("target", svc_target_arg, "Service target")->required();

  auto* cmd_csvc_stop = cmd_csvc->add_subcommand(
    "stop", "Stop a service's running activation (preserves KV state and wallet)");
  cmd_csvc_stop->add_option("target", svc_target_arg, "Service target")->required();

  auto* cmd_csvc_list = cmd_csvc->add_subcommand(
    "list", "List all permanent Compute Services owned by the signer");

  auto* cmd_csvc_destroy = cmd_csvc->add_subcommand(
    "destroy", "Stop and permanently delete a service, refunding remaining balance");
  cmd_csvc_destroy->add_option("target", svc_target_arg, "Service target")->required();

  // ---- mail subcommands (L2 outbound email, via --rpc-port) ----
  auto* cmd_mail = app.add_subcommand(
    "mail", "Outbound email (L2, via --rpc-port)");
  cmd_mail->footer("builtin:mail relays the message. The server burns a per-MB anti-spam fee.");
  cmd_mail->require_subcommand(1);

  std::string mail_to_arg;
  std::string mail_subject_arg;
  std::string mail_attach_arg;
  ces::Bytes mail_body_data;
  std::string mail_in_arg;
  auto mailInAppender = [&](const std::string& s) {
    appendInToken(mail_body_data, s);
  };

  auto* cmd_msend = cmd_mail->add_subcommand(
    "send", "Relay one email. Charges (burns) a per-MB fee from the signer.");
  cmd_msend->add_option("--to", mail_to_arg,
                        "One address, with no name: ana@example.com")->required();
  cmd_msend->add_option("--subject", mail_subject_arg, "Subject line");
  cmd_msend->add_option("--in", mail_in_arg,
                        "Body (repeatable): text, text:T, hex:XX, file:path")
    ->each(mailInAppender)->take_all();
  cmd_msend->add_option("--attach", mail_attach_arg,
                        "One attachment by store path (e.g. /m/<hex>/note.pdf). "
                        "A file with a price goes out for its owner only");

  // ---- think (L2 text in, text out, via --rpc-port) ----
  auto* cmd_think = app.add_subcommand(
    "think", "Language model prompt (L2, via --rpc-port)");
  cmd_think->footer("Sends the prompt to builtin:think and streams the reply to stdout. "
                    "The signer pays for the tokens.");
  std::vector<std::string> think_words;
  ces::Bytes think_in_data;
  std::string think_in_arg;
  std::string think_file_arg;
  cmd_think->add_option("text", think_words,
                        "Prompt words (joined by spaces). With no words and "
                        "no --in, the prompt is read from stdin.");
  cmd_think->add_option("--in", think_in_arg,
                        "Prompt (repeatable): text, text:T, hex:XX, file:path")
    ->each([&](const std::string& s) { appendInToken(think_in_data, s); })
    ->take_all();
  cmd_think->add_option("--file", think_file_arg,
                        "Conversation file in the server's store: its content "
                        "goes before the prompt, and the server appends the "
                        "prompt and the reply to it (when you own it and its "
                        "balance pays the append)");
  bool think_chat_arg = false;
  cmd_think->add_flag("--chat", think_chat_arg,
                      "The input is a chat request in JSON, with messages and "
                      "tools. stdout gets the answer as one JSON object with "
                      "content, tool_calls and finish_reason. See cesh man think");
  bool think_verbose_arg = false;
  cmd_think->add_flag("-v,--verbose", think_verbose_arg,
                      "Also print on stderr the charge (raw units), the file "
                      "append, the tokens the call used and the server's "
                      "limits. Without it, only the reply is printed, and "
                      "stderr has only problems");

  // ---- audit (L2 opaque-handle Lua decryption audit, via --rpc-port) ----
  auto* cmd_audit = app.add_subcommand(
    "audit", "Paid opaque-handle decryption audit (L2, via --rpc-port)");
  cmd_audit->footer("builtin:audit queries capabilities/rates or runs a "
                    "hermetic Lua DSL unpacker script.");
  cmd_audit->require_subcommand(1);
  auto* cmd_acaps = cmd_audit->add_subcommand(
    "caps", "Query server audit capabilities, rates, limits, and balance.");
  auto* cmd_arun = cmd_audit->add_subcommand(
    "run", "Submit a Lua audit DSL script (file path, --in, or stdin).");
  std::string audit_script_file;
  ces::Bytes audit_script_in;
  std::string audit_in_arg;
  cmd_arun->add_option("file", audit_script_file,
                       "Path to a Lua audit DSL script file.");
  cmd_arun->add_option("--in", audit_in_arg,
                       "Script input (repeatable): text, text:T, hex:XX, file:path")
    ->each([&](const std::string& s) { appendInToken(audit_script_in, s); })
    ->take_all();

  // ---- dial (open a byte stream to a running compute instance) ----
  auto* cmd_dial = app.add_subcommand(
    "dial", "Byte stream to a program (L2, via --rpc-port)");
  cmd_dial->footer("Opens a byte stream to the instance over /ces/lua/1: stdin to the program, "
                   "its output to stdout. The end of stdin closes the send side and drains the "
                   "channel. The dial exits with 0 when the program closes the connection or "
                   "ends by itself. When the program fails, when the server is gone, or when "
                   "nothing comes for a minute after the end of stdin, it says so and exits "
                   "with 1. SIGINT and SIGTERM end it with exit 130 "
                   "and 143. With --line, one line goes out and one reply line comes back. On a "
                   "terminal, a line goes out at Enter, and with --raw each key goes out at once.");
  std::string dial_target_arg;
  bool dial_verbose_arg = false;
  cmd_dial->add_option("target", dial_target_arg,
                       "Numeric pid (from `cesh compute ps`) OR permanent "
                       "service target (e.g. lobby@alice, @alice/lobby, "
                       "coolchat, /s/dice.lua).")->required();
  cmd_dial->add_flag("-v,--verbose", dial_verbose_arg,
                     "Print one ATTACH-ok line to stderr on success.");
  bool dial_raw_arg = false;
  cmd_dial->add_flag("--raw", dial_raw_arg,
                     "On a terminal: send each key at once, with no echo, and Enter as \\r. "
                     "Ctrl+C still ends the dial, and the terminal comes back as it was.");
  std::string dial_line_arg;
  uint64_t dial_timeout_arg = 10000;
  cmd_dial->add_option("--line", dial_line_arg,
                       "Send this one line, print the program's one reply line, and end "
                       "(no stdin, no stdout stream). For scripts and cesh chat. The reply is "
                       "the first line after the program's `hello`, so a line that the program "
                       "writes in on_open is taken as the reply.");
  cmd_dial->add_option("--timeout", dial_timeout_arg,
                       "With --line: how long to wait for the reply, in ms (default 10000)");
  uint64_t dial_keepalive_arg = 0;
  cmd_dial->add_option("--test-keepalive-ms", dial_keepalive_arg)->group("");
  bool dial_extsign_arg = false;
  std::string dial_pubkey_arg;
  cmd_dial->add_flag("--extsign", dial_extsign_arg,
                     "External-signing tunnel mode: take bind + ATTACH "
                     "signatures over a stdio control handshake instead of "
                     "signing with a wallet (no private key in this process). "
                     "Requires --pubkey.");
  cmd_dial->add_option("--pubkey", dial_pubkey_arg,
                       "Client public key (64 hex) that signed the bind "
                       "(required with --extsign).");

  // ---- man (the manual built into cesh; needs no server) ----
  ManArgs man_args;
  auto* cmd_man = addManCommand(app, man_args);

  // ---- chat (a conversation that runs cesh; via --rpc-port) ----
  ChatArgs chat_args;
  auto* cmd_chat = addChatCommand(app, chat_args);

  // ---- rpc (JSON requests on stdin, for a program) ----
  auto* cmd_rpc = addRpcCommand(app);

  // ---- bootstrap (wallet, ces.pubcom.org, mining, then a shell) ----
  BootstrapArgs bootstrap_args;
  auto* cmd_bootstrap = addBootstrapCommand(app, bootstrap_args);

#ifdef CES_HYLE
  // ---- hyle: client-side chain verbs (needs --rpc-port; --hyle build only) ----
  std::vector<std::string> hyle_args;
  std::string hyle_source_arg = "/s/hylesolo.lua";
  std::vector<std::string> hyle_in_tokens;
  std::string hyle_in_arg;   // CLI11 target
  std::string hyle_out_arg;
  bool hyle_hex_arg = false;
  uint64_t hyle_fund_arg = 0;
  std::string hyle_chain_arg;
  bool hyle_wait_arg = false;
  auto* cmd_hyle = app.add_subcommand(
    "hyle",
    "Interact with a hyle chain hosted by a compute instance (e.g. hylesolo), over "
    "/ces/lua/1. `hyle list` shows instances; every other verb names one by pid. Reads "
    "relay through; writes build + sign an op and submit it.");
  cmd_hyle->add_option(
    "args", hyle_args,
    "list  |  <pid> <verb> [operands], verb one of: info | config | self | height | "
    "account <hex32> | entry <name> | get <name> | txr <hex32> | nodekey | "
    "put <name> [value] | del <name> | give <name> <newowner-hex32> | rip <name> | "
    "transfer <hex32|e:name> <amount> | mint <hex32> <amount> | seize <from> <to> <amount> | "
    "propose --in <inner> | pending <proposer> | approve <proposer> --in <inner> | submit --in <op bytes> "
    "(mint/seize/propose/approve are validator-only)")->required();
  cmd_hyle->add_option("--source", hyle_source_arg,
                       "list: compute source path to enumerate (default /s/hylesolo.lua).");
  cmd_hyle->add_option("--in", hyle_in_arg,
                       "put value / submit op bytes, repeatable and appended in order: text:S | "
                       "hex:XX | file:PATH | bare text. Carries binary or large content a value "
                       "cannot be typed as.")
    ->each([&](const std::string& s) { hyle_in_tokens.push_back(s); })
    ->take_all();
  cmd_hyle->add_option("--out", hyle_out_arg,
                       "get: write the raw value bytes to this file (default: stdout).");
  cmd_hyle->add_flag("--hex", hyle_hex_arg, "get: print the value as a hex string.");
  cmd_hyle->add_option("--fund", hyle_fund_arg, "put: initial entry funding.");
  cmd_hyle->add_option("--chain", hyle_chain_arg,
                       "Write verbs: sign for the chain with this name only. Without it, cesh "
                       "signs for the chain that the program names.");
  cmd_hyle->add_flag("--wait", hyle_wait_arg,
                     "Write verbs: poll txr until the tx applies or is rejected.");
#endif

  // ---- autoexec subcommands ----
  auto* cmd_autoexec = app.add_subcommand("autoexec", "Boot-time program execution");
  cmd_autoexec->require_subcommand(1);

  std::string autoexec_program_arg;
  uint64_t autoexec_budget_arg = 10000000;
  uint64_t autoexec_allowance_arg = 0;
  std::string autoexec_input_arg;

  uint16_t autoexec_days_arg = 30;
  auto* cmd_axi = cmd_autoexec->add_subcommand("install", "Install autoexec program");
  cmd_axi->add_option("program", autoexec_program_arg, "Program asset ID or name")->required();
  cmd_axi->add_option("--budget", autoexec_budget_arg,
                      "Gas budget per boot execution, in raw units"
                      " (1 credit = 100000000 raw)");
  cmd_axi->add_option("--allowance", autoexec_allowance_arg,
                      "The most that the program can take from your account at each boot, "
                      "in raw units, besides the budget (default: no limit for a program "
                      "of yours, and 0 for one of another account)");
  cmd_axi->add_option("--input", autoexec_input_arg,
    "Input data (hex string; <= ~40 bytes - must fit in the autoexec asset cell)");
  cmd_axi->add_option("--days", autoexec_days_arg, "Days to fund autoexec asset (default 30)");

  readNumbersAsDecimal(app);

  // ---- Parse ----

  try {
    if (argc <= 1)
      throw CLI::CallForHelp();
    std::vector<std::string> words;
    for (int i = 0; i < argc; ++i) words.push_back(wholeWord(argv[i]));
    std::vector<const char*> args;
    for (const std::string& w : words) args.push_back(w.c_str());
    app.parse(argc, args.data());
  } catch (const CLI::RequiredError& e) {
    CLI::App* leaf = &app;
    while (!leaf->get_subcommands().empty()) leaf = leaf->get_subcommands().back();
    std::cout << leaf->help() << "\n";
    std::cerr << "Error: " << e.what() << "\n";
    return 1;
  } catch (const CLI::ParseError& e) {
    return app.exit(e);
  }

  if (parse_only) return 0;
  setup_logger(logLevel);

  if (cmd_man->parsed()) return runMan(app, man_args);

  // ---- Resolve server / proxy: a flag on the command line, else the env ----

  // A --server on the command line is the choice of this one command, so it has
  // priority over $CESH_PROXY too: a proxy leads to its own server only.
  const bool serverGiven = app.get_option("--server")->count() > 0;
  if (const char* e = std::getenv("CESH_SERVER"); e && !serverGiven)
    server_arg = e;
  if (const char* e = std::getenv("CESH_PROXY"); e && !serverGiven && app.get_option("--proxy")->count() == 0)
    proxy_arg = e;

  if (cmd_rpc->parsed()) return runRpc();

  if (cmd_chat->parsed())
    return runChat(chat_args, ChatGlobals{server_arg, proxy_arg, server_key_arg,
                                          wallet_read_arg, actor_arg, rpcPort_arg,
                                          tries_arg, clientPort, cacheOnly, opt_secp});

  bool useProxy = !proxy_arg.empty();
  // A proxy carries the main port only. The services are on the rpc port of the
  // server, so these commands must know the server itself.
  if (useProxy && !serverGiven && !std::getenv("CESH_SERVER") &&
      (cmd_dfile->parsed() || cmd_compute->parsed() || cmd_think->parsed() ||
       cmd_mail->parsed() || cmd_audit->parsed() || cmd_dial->parsed())) {
    std::cerr << "Error: this command goes over UDP to the rpc port of the server, and a "
                 "proxy does not carry it. Set CESH_SERVER to the address of the server.\n";
    return 1;
  }
  boost::asio::ip::udp::endpoint server_endpoint;
  boost::asio::ip::tcp::endpoint proxy_endpoint;
  // `cesh dial` only talks /ces/lua/1 on --rpc-port; it never opens a
  // CesClient session and so doesn't need the main server endpoint.
  // Skip the resolver to allow `--server localhost` (no :port). peer-info
  // resolves its own positional <server>, so it skips this too. `keys` talks
  // to no server, and bootstrap resolves the one that it picks.
  if (!cmd_dial->parsed() && !cmd_peer_info->parsed() && !cmd_keys->parsed() &&
      !cmd_bootstrap->parsed()) {
    try {
      if (useProxy) {
        proxy_endpoint = ces::Resolver::resolveTcp(proxy_arg);
      } else {
        server_endpoint = ces::Resolver::resolveUdp(server_arg);
      }
    } catch (std::exception& e) {
      std::cerr << "Resolve error: " << e.what() << "\n";
      return 1;
    }
  }

  // ---- Session factory ----

  // The key that the server must have, on the main port as on the rpc port.
  minx::Hash expectedKey{};
  if (!server_key_arg.empty()) {
    try { minx::stringToHash(expectedKey, server_key_arg); }
    catch (...) { std::cerr << "Error: bad --server-key.\n"; return 1; }
  }

  auto makeSession = [&](const KeyPair* kp = nullptr)
    -> std::unique_ptr<ClientSession> {
    std::unique_ptr<ClientSession> s;
    if (useProxy)
      s = std::make_unique<ClientSession>(cacheOnly, proxy_endpoint, kp,
                                           tries_arg, reply_ms);
    else
      s = std::make_unique<ClientSession>(cacheOnly, clientPort,
                                           server_endpoint, kp, tries_arg, reply_ms);
    s->client().setTries(tries_arg);
    if (!server_key_arg.empty() && s->client().getServerKey() != expectedKey)
      throw std::runtime_error("the server has the key " +
                               minx::hashToString(s->client().getServerKey()) +
                               ", not the one of --server-key");
    return s;
  };

  // ---- peer-info: positional <server>, unsigned/free, its own session ----
  if (cmd_peer_info->parsed()) {
    boost::asio::ip::udp::endpoint ep;
    try {
      ep = ces::Resolver::resolveUdp(peer_info_server_arg);
    } catch (std::exception& e) {
      std::cerr << "Resolve error: " << e.what() << "\n";
      return 1;
    }
    ClientSession sess(cacheOnly, clientPort, ep, nullptr, tries_arg);
    sess.client().setTries(tries_arg);
    uint16_t count = 0;
    bool found = false;
    minx::Hash pk{};
    std::string addr;
    uint8_t rc = sess.client().queryPeerInfo(peer_info_id_arg, count, found,
                                             pk, addr);
    if (rc != CES_OK) {
      std::cerr << "Peer-Info Failed: " << errorString(rc) << "\n";
      return 1;
    }
    if (g_quiet) {
      std::cout << "{\"count\":" << count << ",\"found\":" << (found ? "true" : "false")
                << ",\"pubkey\":\"" << (found ? minx::hashToString(pk) : "")
                << "\",\"address\":\"" << (found ? jesc(addr) : "") << "\"}\n";
      return 0;
    }
    print_header("Peer slot " + std::to_string(peer_info_id_arg));
    print_field("peers total", std::to_string(count));
    print_field("found", found ? std::string("yes") : std::string("no"));
    if (found) {
      print_field("pubkey", minx::hashToString(pk));
      print_field("address", addr);
    }
    return 0;
  }

  // ---- Load wallet ----
  //
  // cesh wallet resolution order:
  //   1. Explicit --wallet path from CLI
  //   2. CESH_WALLET env var (colon-separated keys)
  //   3. Default file: ~/.cesh/CESH_WALLET

  Wallet wallet;
  auto cesh_home = []() -> std::filesystem::path {
    const std::string h = ces::platform::homeDir();
    return !h.empty() ? std::filesystem::path(h) : std::filesystem::current_path();
  };

  auto cesh_resolve_path = [&](const std::string& arg) -> std::filesystem::path {
    const std::string defaultFilename = "CESH_WALLET";
    std::filesystem::path p = arg.empty()
      ? (cesh_home() / ".cesh") : std::filesystem::path(arg);
    if (arg.empty() && !std::filesystem::exists(p)) {
      try {
        std::filesystem::create_directories(p);
        setSecurePermission(p);
      } catch (...) {}
      return p / defaultFilename;
    }
    if (std::filesystem::is_directory(p))
      return p / defaultFilename;
    return p;
  };

  // Whether the resident wallet was loaded because the user asked for it
  // (-r/--wallet) or implicitly (env var / default file), and from which
  // file. Drives the `keys gen/add -w` save policy: an implicitly loaded
  // wallet must not be silently copied into a different file.
  const bool walletExplicit = app.count("-r") || app.count("--wallet");
  std::filesystem::path walletLoadedPath;
  try {
    if (walletExplicit) {
      auto wp = cesh_resolve_path(wallet_read_arg);
      if (std::filesystem::exists(wp)) {
        wallet.loadFromFile(wp);
        walletLoadedPath = wp;
      } else if (!cmd_keys_gen->parsed() && !cmd_keys_add->parsed() &&
                 !cmd_bootstrap->parsed()) {
        // Those three can make the file. Each other command wants the keys in it,
        // and an empty wallet would look as if they were lost.
        std::cerr << "Warning: there is no wallet file " << wp.string() << "\n";
      }
    } else if (const char* envVal = std::getenv("CESH_WALLET")) {
      wallet.loadFromString(envVal);
    } else {
      auto wp = cesh_resolve_path("");
      if (std::filesystem::exists(wp)) {
        wallet.loadFromFile(wp);
        walletLoadedPath = wp;
      }
    }
  } catch (const std::exception& e) {
    std::cerr << "Error: " << e.what() << "\n";
    if (std::getenv("CESH_WALLET")) {
      std::cerr << "Hint: $CESH_WALLET is inline keys "
                   "(\"01abc...:00def...\"), not a file path.\n"
                   "      For a file, use --wallet /path/to/wallet.\n";
    }
    return 1;
  }
  const int walletPreloaded = wallet.size();

  if (cmd_bootstrap->parsed()) {
    BootstrapEnv be;
    be.wallet = &wallet;
    be.walletFromEnv = !walletExplicit && std::getenv("CESH_WALLET");
    be.walletPath = !walletLoadedPath.empty()
      ? walletLoadedPath
      : cesh_resolve_path(walletExplicit ? wallet_read_arg : "");
    be.actor = actor_arg;
    // Only a --server on the command line; $CESH_SERVER is what bootstrap sets.
    if (app.get_option("--server")->count() > 0)
      be.server = app.get_option("--server")->as<std::string>();
    if (!server_key_arg.empty()) be.serverKey = expectedKey;
    be.cacheOnly = cacheOnly;
    be.tries = tries_arg;
    be.replyMs = reply_ms;
    return runBootstrap(bootstrap_args, be);
  }

  // ---- Subcommand: keys ----

  if (cmd_keys->parsed()) {
    if (cmd_keys->get_subcommands().empty()) {
      std::cout << cmd_keys->help() << "\n";
      return 0;
    }

    KeyAlgo algo = opt_secp ? KeyAlgo::SECP256K1 : KeyAlgo::ED25519;

    if (cmd_keys_gen->parsed()) {
      int firstNew = wallet.generate(gen_count, algo);
      std::cout << "Generated " << gen_count << " "
                << (opt_secp ? "secp256k1" : "ed25519") << " keys.\n";
      for (int i = firstNew; i < wallet.size(); ++i) {
        KeyPair kp = wallet.keyPair(i);
        std::cout << "[@" << i << "] " << Wallet::algoLabel(kp) << " "
                  << wallet.keyHex(i) << " (" << kp.getPublicKeyHexStr()
                  << ")\n";
      }
      if (!cmd_keys_gen->count("-w"))
        std::cerr << "WARNING: generated keys were NOT saved anywhere; "
                     "re-run with -w [path], or persist the printed key "
                     "with 'keys add <key> -w'.\n";
    }

    if (cmd_keys_add->parsed()) {
      try {
        wallet.addKey(keys_add_arg, algo);
        // A key with a prefix (66 characters) names its own algorithm.
        const bool secp = keys_add_arg.size() == 66
          ? Wallet::loadKey(keys_add_arg).getAlgorithm() == KeyAlgo::SECP256K1
          : opt_secp;
        std::cout << "Added "
                  << (secp ? "secp256k1" : "ed25519")
                  << " key to wallet.\n";
      } catch (std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
      }
      if (!cmd_keys_add->count("-w"))
        std::cerr << "WARNING: the key was NOT saved anywhere; re-run with "
                     "-w [path] to write it to a wallet file. Keep your copy "
                     "of the key until then.\n";
    }

    if (cmd_keys_list->parsed()) {
      for (int i = 0; i < wallet.size(); ++i) {
        KeyPair kp = wallet.keyPair(i);
        const std::string& priv = wallet.keyHex(i);
        std::string shown = keys_show_secrets
          ? priv
          : priv.substr(0, 6) + "..." + priv.substr(priv.size() - 4);
        std::cout << "[@" << i << "] " << Wallet::algoLabel(kp) << " "
                  << shown
                  << (keys_show_public ? (" (" + kp.getPublicKeyHexStr() + ")")
                                       : "")
                  << "\n";
      }
      if (!keys_show_secrets && wallet.size() > 0) {
        if (!keys_show_public)
          std::cerr << "(-p shows the public keys. Give only a public key to others)\n";
        std::cerr << "(private keys masked; --secrets prints them)\n";
      }
    }

    if (cmd_keys->get_subcommand("export")->parsed()) {
      std::cout << "export CESH_WALLET=\"";
      bool first = true;
      for (auto& k : wallet.keys()) {
        if (!first)
          std::cout << ":";
        std::cout << k;
        first = false;
      }
      std::cout << "\"\n";
    }

    if (cmd_keys_gen->count("-w") || cmd_keys_add->count("-w")) {
      auto savePath = cesh_resolve_path(wallet_save_arg);
      // Saving back into the file the wallet was loaded from is an append;
      // saving an implicitly loaded wallet into a DIFFERENT file would
      // silently copy the resident private keys into it. In that case save
      // only the new keys; an explicit -r means the user chose the merge.
      bool samePath = false;
      if (!walletLoadedPath.empty()) {
        std::error_code ec;
        samePath = std::filesystem::weakly_canonical(savePath, ec) ==
                   std::filesystem::weakly_canonical(walletLoadedPath, ec);
      }
      // Adds the keys of `src` from `from` on to the file. Its own keys stay.
      auto addToFile = [&](const Wallet& src, int from) {
        Wallet out;
        if (std::filesystem::exists(savePath)) out.loadFromFile(savePath);
        const int kept = out.size();
        for (int i = from; i < src.size(); ++i)
          out.addKey(src.keyHex(i), KeyAlgo::ED25519, src.label(i));
        out.saveToFile(savePath);
        if (kept > 0)
          std::cout << "The " << kept << " key(s) already in "
                    << savePath.string() << " stay in it.\n";
        // The list above has the numbers of this run. The new keys are the last ones
        // of the file.
        const int first = out.size() - (wallet.size() - walletPreloaded);
        if (cmd_keys_gen->parsed() && first != walletPreloaded)
          std::cout << "With -r " << savePath.string()
                    << ", the first new key is @" << first << ".\n";
      };
      try {
        if (walletExplicit || samePath || walletPreloaded == 0) {
          if (samePath) wallet.saveToFile(savePath);
          else          addToFile(wallet, 0);
          std::cout << "Saved wallet to " << savePath.string() << "\n";
          if (walletPreloaded > 0 && !samePath)
            std::cout << "Note: " << walletPreloaded
                      << " pre-existing key(s) from the -r wallet were saved"
                         " too.\n";
        } else if (wallet.size() > walletPreloaded) {
          addToFile(wallet, walletPreloaded);
          std::cout << "Saved " << wallet.size() - walletPreloaded
                    << " new key(s) to " << savePath.string() << " ("
                    << walletPreloaded
                    << " resident wallet key(s) NOT copied; use -r to"
                       " merge them explicitly)\n";
        } else {
          // `keys add` of a key that the wallet in use has. The file can be
          // without it.
          Wallet named;
          named.addKey(keys_add_arg, algo);
          addToFile(named, 0);
          std::cout << "Saved 1 key to " << savePath.string() << "\n";
        }
      } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
      }
    }

    return 0;
  }

  // ---- Subcommand: query (unsigned, no actor needed) ----

  if (cmd_query->parsed()) {
    try {
      auto sess = makeSession();
      auto& cc = sess->client();

      std::string hex = resolveAccountArg(wallet, cc, query_account_arg);
      minx::Hash h;
      minx::stringToHash(h, hex);
      int64_t b;
      uint32_t n;
      HashPrefix xd{};
      uint64_t xa = 0;
      uint32_t xt = 0;
      if (cc.queryAccount(Account::getMapKey(h), b, n, xd, xa, xt) == CES_OK) {
        if (g_quiet) {
          std::cout << accountJson(hex, b, n, xd, xa, xt) << "\n";
        } else {
          print_header("Account (Unsigned)");
          print_field("Key", hex);
          // The reply has no "exists" flag: a key with no account reads as all
          // zeros. A real account cannot stay at zero (the daily fee deletes it).
          if (b == 0 && n == 0 && xa == 0 && xt == 0)
            print_field("Account", "none (this key has no account on this server)");
          // Signed: an unpaid payment account has minus the amount to pay.
          print_field("Balance", std::to_string(b));
          print_field("Nonce", n);
          print_field("LastXferDest", hashPrefixToString(xd));
          print_field("LastXferAmount", xa);
          print_field("LastXferTime", xt);
          std::cout << std::endl;
        }
      } else {
        std::cerr << "Query failed (check logs)\n";
        return 1;
      }
    } catch (std::exception& e) {
      std::cerr << "Error: " << e.what() << "\n";
      return 1;
    }
    return 0;
  }

  // ---- Subcommand: ping (unsigned, no actor needed) ----

  if (cmd_ping->parsed()) {
    try {
      auto sess = makeSession();
      auto& cc = sess->client();
      if (g_quiet) {
        std::cout << pingJson(cc) << "\n";
      } else {
        std::cout << "status=ok\n"
                  << "server_key=" << minx::hashToString(cc.getServerKey())
                  << "\n"
                  << "server_id=" << hashPrefixToString(cc.getServerId()) << "\n"
                  << "min_difficulty="
                  << static_cast<unsigned>(cc.getMinDifficulty()) << "\n"
                  << "min_secs_pow="
                  << cc.getMinSecsPoW() * 60 << "\n"   // from minutes
                  << "pending_pows=" << cc.getPendingPoWs() << "\n"
                  << "tps=" << cc.getTps() << "\n"
                  << "rpc_port=" << cc.getServerRpcPort() << "\n"
                  << "pow_engine="
                  << (cc.getServerPowEngine() < 0
                        ? "unknown"
                        : (cc.getServerPowEngine() ? "yes" : "no"))
                  << "\n";
      }
    } catch (std::exception& e) {
      if (g_quiet)
        std::cerr << "{\"status\":\"error\",\"error\":\"" << jesc(e.what())
                  << "\"}\n";
      else
        std::cout << "status=error\nerror=" << e.what() << "\n";
      return 1;
    }
    return 0;
  }

  // ---- Subcommand: asset query (unsigned, no actor needed) ----

  if (cmd_aq->parsed()) {
    try {
      auto sess = makeSession();
      auto& cc = sess->client();

      auto aid = parseAssetKey(asset_id_arg);
      HashPrefix owner{};
      AssetData content{};
      uint16_t balance = 0;
      uint32_t price = 0;
      uint8_t rc = cc.queryAsset(aid, owner, content, balance, price);
      if (rc == CES_OK) {
        HashPrefix zero{};
        if (owner == zero) {
          std::cerr << "Asset not found.\n";
          return 1;
        }
        if (g_quiet) {
          std::cout << assetJson(asset_id_arg, owner, balance, price, content) << "\n";
        } else {
          std::string flagsStr;
          if (isAssetPrivate(balance))   flagsStr += " private";
          if (isAssetOwned(balance))     flagsStr += " asset-owned";
          if (isAssetImmutable(balance)) flagsStr += " immutable";
          if (isAssetOwnerPays(balance)) flagsStr += " owner-pays";
          print_header("Asset (Unsigned)");
          print_field("Query ID", asset_id_arg);
          print_field("Owner ID", hashPrefixToString(owner));
          print_field("Balance",
                      std::to_string(assetDays(balance)) + " days" + flagsStr);
          print_field("Price", price == 0 ? std::string("not for sale")
                                          : std::to_string(price) + " credits");
          print_field("Content", contentToDisplayString(content));
          std::cout << std::endl;
        }
      } else {
        std::cerr << "Query Failed: " << errorString(rc) << "\n";
        return 1;
      }
    } catch (std::exception& e) {
      std::cerr << "Error: " << e.what() << "\n";
      return 1;
    }
    return 0;
  }

  if (cmd_alias_read->parsed()) {
    try {
      auto sess = makeSession();
      auto& cc = sess->client();
      if (cmd_alias_read->count("length") == 0) {
        if (alias_offset_arg > ces::ALIAS_VALUE_BYTES) {
          std::cerr << "Error: offset past end of image.\n";
          return 1;
        }
        alias_length_arg =
          static_cast<uint16_t>(ces::ALIAS_VALUE_BYTES - alias_offset_arg);
      }
      ces::Bytes bytes;
      bool found = false;
      uint8_t rc = cc.readAlias(alias_id_arg, alias_offset_arg,
                                alias_length_arg, bytes, found);
      if (rc != CES_OK) {
        std::cerr << "Query Failed: " << errorString(rc) << "\n";
        return 1;
      }
      if (!found) {
        std::cerr << "Alias not found.\n";
        return 1;
      }
      if (g_quiet) {
        // Pipe mode: data only, raw bytes.
        ces::platform::setStdoutBinary();
        std::cout.write(reinterpret_cast<const char*>(bytes.data()),
                        static_cast<std::streamsize>(bytes.size()));
      } else {
        print_header("Alias Read (Unsigned)");
        print_field("Alias ID", std::to_string(alias_id_arg));
        print_field("Offset", std::to_string(alias_offset_arg));
        print_field("Length", std::to_string(bytes.size()));
        print_field("Bytes", ces::bytesToHex(bytes));
        std::cout << std::endl;
      }
    } catch (std::exception& e) {
      std::cerr << "Error: " << e.what() << "\n";
      return 1;
    }
    return 0;
  }

  // ---- Subcommand: keyname query/resolve (unsigned, no actor needed) ----

  if (cmd_keyname->parsed() && cmd_keyname->get_subcommands().empty()) {
    std::cout << cmd_keyname->help() << "\n";
    return 0;
  }

  // The answer of `keyname resolve` and of `keyname sresolve`.
  auto printResolved = [&](bool found, const minx::Hash& key) {
    if (g_quiet) {
      std::cout << keyNameJson(keyname_name_arg, found, key) << "\n";
    } else if (found) {
      print_header("Keyname");
      print_field("Name", keyname_name_arg);
      print_field("Key", minx::hashToString(key));
    } else {
      std::cout << "No key registered for this name.\n";
    }
  };

  if (cmd_kn_query->parsed() || cmd_kn_resolve->parsed()) {
    try {
      auto sess = makeSession();
      auto& cc = sess->client();
      bool found = false;
      if (cmd_kn_query->parsed()) {
        minx::Hash key;
        minx::stringToHash(key, wallet.resolveKey(keyname_key_arg));
        ces::Bytes name;
        uint8_t rc = cc.queryKeyName(key, name, found);
        if (rc != CES_OK) {
          std::cerr << "Keyname query failed: " << errorString(rc) << "\n";
          return 1;
        }
        std::string nameStr(name.begin(), name.end());
        if (g_quiet) {
          std::cout << "{\"key\":\"" << jesc(minx::hashToString(key))
                    << "\",\"found\":" << (found ? "true" : "false")
                    << ",\"name\":\"" << jesc(nameStr) << "\"}\n";
        } else if (found) {
          print_header("Keyname");
          print_field("Key", minx::hashToString(key));
          print_field("Name", termSafe(nameStr));
        } else {
          std::cout << "No name registered for this key.\n";
        }
      } else {
        ces::Bytes name(keyname_name_arg.begin(), keyname_name_arg.end());
        minx::Hash key{};
        uint8_t rc = cc.queryKeyNameByName(name, key, found);
        if (rc != CES_OK) {
          std::cerr << "Keyname resolve failed: " << errorString(rc) << "\n";
          return 1;
        }
        printResolved(found, key);
      }
      return found ? 0 : 1;
    } catch (std::exception& e) {
      std::cerr << "Error: " << e.what() << "\n";
      return 1;
    }
  }

  // ---- All remaining subcommands need an actor key ----

  if (cmd_asset->parsed() && cmd_asset->get_subcommands().empty()) {
    std::cout << cmd_asset->help() << "\n";
    return 0;
  }
  if (cmd_alias->parsed() && cmd_alias->get_subcommands().empty()) {
    std::cout << cmd_alias->help() << "\n";
    return 0;
  }

  // ceslib's handler for SIGINT and SIGTERM only sets a flag. Most commands wait
  // where nothing reads it, so a signal must end them. In a capture (cesh chat)
  // the signals belong to the caller.
  if (!ces::platform::isStdioCaptured() &&
      !cmd_ccall->parsed() && !cmd_dfg->parsed() &&
      (cmd_mine->parsed() || cmd_dfile->parsed() || cmd_compute->parsed() ||
       cmd_mail->parsed() || cmd_think->parsed() || cmd_audit->parsed())) {
    std::signal(SIGINT, SIG_DFL);
    std::signal(SIGTERM, SIG_DFL);
  }

  // ---- dial --extsign — external-signing tunnel; no wallet/private key. ----
  // Handled before actor/wallet resolution: there is deliberately no key here;
  // the bind + ATTACH signatures arrive over a stdio control handshake.
  if (cmd_dial->parsed() && dial_extsign_arg) {
    if (dial_pubkey_arg.empty()) {
      std::cerr << "Error: --extsign requires --pubkey <64 hex>.\n";
      return 1;
    }
    DialArgs da;
    da.serverHost = server_arg;
    if (auto colon = da.serverHost.rfind(':'); colon != std::string::npos)
      da.serverHost = da.serverHost.substr(0, colon);
    if (da.serverHost.empty()) da.serverHost = "localhost";
    da.rpcPort     = rpcPort_arg;
    {
      uint64_t numPid = 0;
      if (parseNumericPid(dial_target_arg, numPid)) da.pid = numPid;
      else                                          da.target = dial_target_arg;
    }
    da.verbose     = dial_verbose_arg;
    da.extSign     = true;
    da.clientPubkeyHex = dial_pubkey_arg;
    if (!server_key_arg.empty()) {
      minx::Hash pk{};
      try { minx::stringToHash(pk, server_key_arg); da.expectedServerPk = pk; }
      catch (...) { std::cerr << "Error: bad --server-key.\n"; return 1; }
    }
    return runDial(da);
  }

  bool needs_actor =
    (cmd_squery->parsed() || cmd_transfer->parsed() || cmd_payment->parsed() ||
     cmd_cross->parsed() || cmd_sinfo->parsed() || cmd_binfo->parsed() ||
     cmd_mine->parsed() ||
     cmd_asset->parsed() || cmd_file->parsed() || cmd_autoexec->parsed() ||
     cmd_dfile->parsed() || cmd_compute->parsed() || cmd_dial->parsed() ||
     cmd_mail->parsed() || cmd_think->parsed() || cmd_audit->parsed() ||
     cmd_gossip->parsed() ||
     cmd_alias_write->parsed() ||
     cmd_alias_rm->parsed() || cmd_alias_run->parsed() ||
     cmd_keyname->parsed());

#ifdef CES_HYLE
  needs_actor = needs_actor || cmd_hyle->parsed();
#endif

  if (!needs_actor)
    return 0;

  KeyPair actorKey;
  try {
    actorKey = wallet.resolveActor(actor_arg);
  } catch (std::exception& e) {
    std::cerr << e.what() << "\n";
    return 1;
  }

  // ---- dial — bypass the main UDP CesClient (only needs --rpc-port) ----
  if (cmd_dial->parsed()) {
    DialArgs da;
    // server_arg may be "host" or "host:port"; the trailing :port (if
    // present) is the main CES port, not the rpc port. We only want
    // the host here.
    da.serverHost = server_arg;
    if (auto colon = da.serverHost.rfind(':');
        colon != std::string::npos)
      da.serverHost = da.serverHost.substr(0, colon);
    if (da.serverHost.empty()) da.serverHost = "localhost";
    da.rpcPort     = rpcPort_arg;
    if (da.rpcPort == 0) {
      // No --rpc-port: take the one the server announces in its handshake,
      // as the other rpc commands do.
      // (The main endpoint is not resolved for dial; resolve it here.)
      try {
        ClientSession sess(cacheOnly, clientPort, ces::Resolver::resolveUdp(server_arg),
                           &actorKey, tries_arg);
        da.rpcPort = sess.client().getServerRpcPort();
      } catch (const std::exception& e) {
        // Nobody answers there, or it is not an address.
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
      }
      if (da.rpcPort == 0) {
        std::cerr << "Error: dial needs the server's rpc port, and the server did not "
                     "announce one. Give --rpc-port.\n";
        return 1;
      }
    }
    {
      uint64_t numPid = 0;
      if (parseNumericPid(dial_target_arg, numPid)) da.pid = numPid;
      else                                          da.target = dial_target_arg;
    }
    da.signerKey   = actorKey;
    da.verbose     = dial_verbose_arg;
    da.raw         = dial_raw_arg;
    if (dial_keepalive_arg) da.keepAlive = std::chrono::milliseconds(dial_keepalive_arg);
    if (!server_key_arg.empty()) {
      minx::Hash pk{};
      try { minx::stringToHash(pk, server_key_arg); da.expectedServerPk = pk; }
      catch (...) { std::cerr << "Error: bad --server-key.\n"; return 1; }
    }
    if (app.get_subcommand("dial")->count("--line") > 0) {
      // One line out, one line back: no stdin or stdout stream, and a time
      // limit, so a script (or cesh chat) can use it.
      DialLineSession sess;
      std::string e = sess.open(da);
      if (e.empty()) {
        std::string reply;
        e = sess.request(dial_line_arg, reply, std::chrono::milliseconds(dial_timeout_arg));
        if (e.empty()) {
          std::cout << reply << "\n";
          return 0;
        }
      }
      std::cerr << "Dial failed: " << e << "\n";
      return 1;
    }
    return runDial(da);
  }

#ifdef CES_HYLE
  // ---- hyle — build/sign/relay to a chain-hosting instance (only needs --rpc-port) ----
  if (cmd_hyle->parsed()) {
    HyleCli hc;
    hc.host = server_arg;
    if (auto colon = hc.host.rfind(':'); colon != std::string::npos)
      hc.host = hc.host.substr(0, colon);
    if (hc.host.empty()) hc.host = "localhost";
    hc.rpcPort = rpcPort_arg;
    if (hc.rpcPort == 0) {
      // No --rpc-port: the one that the server announces, as each other command.
      try {
        hc.rpcPort = makeSession(&actorKey)->client().getServerRpcPort();
      } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
      }
      if (hc.rpcPort == 0) {
        std::cerr << "Error: hyle needs the server's rpc port, and the server did not "
                     "announce one. Give --rpc-port.\n";
        return 1;
      }
    }
    hc.actorKey = actorKey;
    if (!server_key_arg.empty()) {
      minx::Hash pk{};
      try { minx::stringToHash(pk, server_key_arg); hc.expectedServerPk = pk; }
      catch (...) { std::cerr << "Error: bad --server-key.\n"; return 1; }
    }
    hc.source = hyle_source_arg;
    hc.inTokens = hyle_in_tokens;
    hc.outPath = hyle_out_arg;
    hc.hexOut = hyle_hex_arg;
    hc.args = hyle_args;
    hc.fund = hyle_fund_arg;
    hc.chain = hyle_chain_arg;
    hc.wait = hyle_wait_arg;
    hc.quiet = g_quiet;
    return runHyle(hc);
  }
#endif

  try {
    auto sess = makeSession(&actorKey);
    auto& cc = sess->client();

    // ---- alias signed handlers (write / rm) ----
    if (cmd_alias_write->parsed()) {
      ces::Bytes bytes;
      if (!alias_hexcontent_arg.empty())
        bytes = ces::parseHex(alias_hexcontent_arg);
      else if (!alias_content_arg.empty())
        bytes.assign(alias_content_arg.begin(), alias_content_arg.end());
      if (alias_offset_arg + bytes.size() > ces::ALIAS_VALUE_BYTES) {
        std::cerr << "Error: patch runs past end of image ("
                  << ces::ALIAS_VALUE_BYTES << " bytes).\n";
        return 1;
      }
      uint32_t id = 0;
      uint8_t rc = cc.writeAlias(alias_id_arg, alias_offset_arg, bytes, id);
      if (rc != CES_OK) {
        std::cerr << "Alias write failed: " << errorString(rc) << "\n";
        return 1;
      }
      if (g_quiet) std::cout << "{\"aliasId\":" << id << "}\n";
      else {
        print_header("Alias Write");
        print_field("Alias ID", std::to_string(id));
        std::cout << "Success.\n";
      }
      return 0;
    }
    if (cmd_alias_run->parsed()) {
      ces::Bytes input;
      if (!alias_run_input_arg.empty())
        input = ces::parseHex(alias_run_input_arg);
      uint64_t vmError = 0, budgetUsed = 0;
      ces::Bytes output;
      uint64_t allowance = alias_run_allowance_arg;
      if (cmd_alias_run->count("--allowance") == 0) {
        ces::Bytes head;   // the cell starts with its owner
        bool found = false;
        HashPrefix owner{};
        const bool known = cc.readAlias(alias_id_arg, 0, owner.size(), head, found) ==
                             CES_OK && found && head.size() == owner.size();
        if (known) std::copy(head.begin(), head.end(), owner.begin());
        allowance = defaultAllowance(known, owner, actorKey);
      }
      uint8_t rc = cc.runAlias(alias_id_arg, alias_run_budget_arg, input,
                               vmError, budgetUsed, output,
                               alias_run_nonceless, allowance);
      if (rc == CES_OK) {
        if (g_quiet) {
          std::cout << "{\"vmError\":" << vmError
                    << ",\"budgetUsed\":" << budgetUsed
                    << ",\"outputHex\":\"" << ces::bytesToHex(output)
                    << "\"}\n";
        } else {
          print_header("Alias Executed");
          print_field("Alias ID", std::to_string(alias_id_arg));
          print_field("VM Error", std::to_string(vmError) + " (" +
                                    vmErrorString(vmError) + ")");
          print_field("Budget Used", std::to_string(budgetUsed));
          if (vmError == CESVM_BUDGET && budgetUsed == 0)
            std::cout << "Note: the gas reservation itself failed, so Budget"
                         " Used reads 0; the run needs a larger --budget.\n";
          if (!output.empty())
            print_field("Output", ces::bytesToHex(output));
          std::cout << "Success.\n";
        }
        return 0;
      }
      std::cerr << "Alias run failed: " << errorString(rc)
                << " (vmError " << vmError << " " << vmErrorString(vmError)
                << ")\n";
      return 1;
    }
    if (cmd_alias_rm->parsed()) {
      uint8_t rc = cc.deleteAlias();
      if (rc != CES_OK) {
        std::cerr << "Alias delete failed: " << errorString(rc) << "\n";
        return 1;
      }
      if (!g_quiet) { print_header("Alias Deleted"); std::cout << "Success.\n"; }
      return 0;
    }

    // ---- handleAsset handler ----
    auto handleAsset = [&]() -> int {
    // Resolve content from --content (text) or --hexcontent (hex)
    auto resolveContent = [&]() -> AssetData {
      if (!asset_hexcontent_arg.empty())
        return parseHexContent(asset_hexcontent_arg);
      if (!asset_content_arg.empty())
        return parseAssetContent(asset_content_arg);
      throw std::runtime_error("Specify --content or --hexcontent");
    };

    if (cmd_ac->parsed()) {
      auto aid = parseAssetKey(asset_id_arg);
      auto ctn = resolveContent();
      uint8_t rc = cc.createAsset(aid, ctn, asset_days_arg,
                                  asset_private_arg, asset_immutable_arg,
                                  asset_owner_pays_arg);
      if (rc == CES_OK) {
        print_header("Asset Created");
        print_field("Asset", asset_id_arg);
        print_field("Days", asset_days_arg);
        std::cout << "Success.\n";
      } else {
        std::cerr << "Create Failed: " << errorString(rc) << "\n";
        return 1;
      }

    } else if (cmd_arg->parsed()) {
      minx::Hash firstKey{};
      if (asset_range_prefix_arg.empty()) {
        minx::Hash r = KeyPair().getPublicKeyAsHash();   // fresh random entropy
        for (int i = 0; i < 24; ++i) firstKey[i] = r[i];
      } else {
        auto pb = ces::parseHex(asset_range_prefix_arg);
        if (pb.size() < 24) {
          std::cerr << "prefix must be at least 24 bytes of hex\n";
          return 1;
        }
        for (int i = 0; i < 24; ++i) firstKey[i] = pb[i];
      }
      uint8_t rc = cc.createAssetRange(firstKey, asset_range_count_arg,
                                       asset_days_arg);
      if (rc == CES_OK) {
        if (g_quiet) {
          std::cout << "{\"handle\":\"" << minx::hashToString(firstKey)
                    << "\",\"cells\":" << asset_range_count_arg << "}\n";
          return 0;
        }
        print_header("Asset Range Created");
        print_field("Cells", asset_range_count_arg);
        print_field("Handle", minx::hashToString(firstKey));
        std::cout << "Success.\n";
      } else {
        std::cerr << "Create Range Failed: " << errorString(rc) << "\n";
        printPlaceUnknown(rc, firstKey);
        return 1;
      }

    } else if (cmd_au->parsed()) {
      auto aid = parseAssetKey(asset_id_arg);
      auto ctn = resolveContent();
      HashPrefix own;
      if (asset_target_arg.empty())
        own = Account::getMapKey(actorKey.getPublicKeyAsHash());
      else {
        minx::Hash t;
        minx::stringToHash(t, wallet.resolveKey(asset_target_arg));
        own = Account::getMapKey(t);
      }
      uint32_t storedPrice;
      if (validatePrice(asset_price_arg, storedPrice) != 0) {
        std::cerr << "Invalid price. Max: " << UINT32_MAX << "\n";
        return 1;
      }
      uint8_t rc = cc.updateAsset(aid, own, ctn, storedPrice);
      if (rc == CES_OK) {
        print_header("Asset Updated");
        print_field("Asset", asset_id_arg);
        print_field("Price (whole credits)", asset_price_arg);
        std::cout << "Success.\n";
      } else {
        std::cerr << "Update Failed: " << errorString(rc) << "\n";
        return 1;
      }

    } else if (cmd_am->parsed()) {
      auto aid = parseAssetKey(asset_id_arg);
      HashPrefix own;
      if (asset_target_arg.empty())
        own = Account::getMapKey(actorKey.getPublicKeyAsHash());
      else {
        minx::Hash t;
        minx::stringToHash(t, wallet.resolveKey(asset_target_arg));
        own = Account::getMapKey(t);
      }
      uint32_t storedPrice;
      if (validatePrice(asset_price_arg, storedPrice) != 0) {
        std::cerr << "Invalid price. Max: " << UINT32_MAX << "\n";
        return 1;
      }
      uint8_t rc = cc.updateAssetMeta(aid, own, storedPrice);
      if (rc == CES_OK) {
        print_header("Asset Meta Updated");
        print_field("Asset", asset_id_arg);
        std::cout << "Success.\n";
      } else {
        std::cerr << "Meta Update Failed: " << errorString(rc) << "\n";
        return 1;
      }

    } else if (cmd_aop->parsed()) {
      auto aid = parseAssetKey(asset_id_arg);
      uint8_t rc = cc.setAssetOwnerPays(aid, !asset_owner_pays_off);
      if (rc == CES_OK) {
        if (!g_quiet) {
          print_header(asset_owner_pays_off ? "Asset Owner-Pays Disabled"
                                            : "Asset Owner-Pays Enabled");
          print_field("Asset", asset_id_arg);
          std::cout << "Success.\n";
        }
      } else {
        std::cerr << "Owner-Pays Toggle Failed: " << errorString(rc) << "\n";
        return 1;
      }

    } else if (cmd_af->parsed()) {
      auto aid = parseAssetKey(asset_id_arg);
      auto ctn = resolveContent();
      uint8_t rc = cc.updateAssetFast(aid, ctn);
      if (rc == CES_OK) {
        print_header("Asset Fast-Updated");
        print_field("Asset", asset_id_arg);
        std::cout << "Success.\n";
      } else {
        std::cerr << "Fast Update Failed: " << errorString(rc) << "\n";
        return 1;
      }

    } else if (cmd_afd->parsed()) {
      auto aid = parseAssetKey(asset_id_arg);
      uint8_t rc = cc.fundAsset(aid, asset_days_arg);
      if (rc == CES_OK) {
        print_header("Asset Funded");
        print_field("Asset", asset_id_arg);
        print_field("Days Added", asset_days_arg);
        std::cout << "Success.\n";
      } else {
        std::cerr << "Fund Failed: " << errorString(rc) << "\n";
        return 1;
      }

    } else if (cmd_ab->parsed()) {
      auto aid = parseAssetKey(asset_id_arg);
      uint64_t realAmount = asset_buy_amount_arg * ces::PRICE_UNIT;
      uint8_t rc = cc.buyAsset(aid, realAmount);
      if (rc == CES_OK) {
        print_header("Asset Purchased");
        print_field("Asset", asset_id_arg);
        print_field("Limit (whole credits)", asset_buy_amount_arg);
        std::cout << "Success.\n";
      } else {
        std::cerr << "Buy Failed: " << errorString(rc) << "\n";
        return 1;
      }

    } else if (cmd_ag->parsed()) {
      auto aid = parseAssetKey(asset_id_arg);
      minx::Hash t;
      minx::stringToHash(t, wallet.resolveKey(asset_target_arg));
      uint8_t rc = cc.giveAsset(aid, Account::getMapKey(t));
      if (rc == CES_OK) {
        print_header("Asset Given");
        print_field("Asset", asset_id_arg);
        print_field("New Owner", asset_target_arg);
        std::cout << "Success.\n";
      } else {
        std::cerr << "Give Failed: " << errorString(rc) << "\n";
        return 1;
      }

    } else if (cmd_ar->parsed()) {
      auto aid = parseAssetKey(asset_id_arg);
      ces::Bytes input;
      if (!asset_run_input_arg.empty())
        input = ces::parseHex(asset_run_input_arg);
      uint64_t vmError = 0, budgetUsed = 0;
      ces::Bytes output;
      uint64_t allowance = asset_run_allowance_arg;
      if (cmd_ar->count("--allowance") == 0) {
        allowance = defaultAssetAllowance(cc, aid, actorKey);
      }
      uint8_t rc = cc.runAsset(aid, asset_run_budget_arg, input,
                                vmError, budgetUsed, output,
                                asset_run_nonceless,
                                allowance);
      uint64_t allowanceUsed = cc.getLastRunAssetAllowanceUsed();
      if (g_quiet) {
        if (rc != CES_OK) {
          std::cerr << "Asset run failed: " << errorString(rc) << " (vmError " << vmError
                    << " " << vmErrorString(vmError) << ")\n";
          return 1;
        }
        std::cout << "{\"vmError\":" << vmError
                  << ",\"budgetUsed\":" << budgetUsed
                  << ",\"allowanceUsed\":" << allowanceUsed
                  << ",\"outputHex\":\"" << ces::bytesToHex(output) << "\"}\n";
        return 0;
      }
      // The server counts the allowance only when there is a limit.
      const std::string allowanceText =
        allowance == std::numeric_limits<uint64_t>::max()
          ? "not counted (no limit)"
          : std::to_string(allowanceUsed);
      if (rc == CES_OK) {
        print_header("Asset Executed");
        print_field("Asset", asset_id_arg);
        print_field("VM Error", std::to_string(vmError) + " (" +
                                  vmErrorString(vmError) + ")");
        print_field("Budget Used", std::to_string(budgetUsed));
        print_field("Allowance Used", allowanceText);
        if (vmError == CESVM_BUDGET && budgetUsed == 0)
          std::cout << "Note: the gas reservation itself failed, so Budget"
                       " Used reads 0; the run needs a larger --budget.\n";
        if (!output.empty())
          print_field("Output", ces::bytesToHex(output));
        std::cout << "Success.\n";
      } else {
        print_header("Asset Execution Failed");
        print_field("Error", errorString(rc));
        print_field("VM Error", std::to_string(vmError) + " (" +
                                  vmErrorString(vmError) + ")");
        print_field("Budget Used", std::to_string(budgetUsed));
        print_field("Allowance Used", std::to_string(allowanceUsed));
        if (vmError == CESVM_BUDGET && budgetUsed == 0)
          std::cout << "Note: the gas reservation itself failed, so Budget"
                       " Used reads 0; the run needs a larger --budget.\n";
        return 1;
      }

    } else if (cmd_adb->parsed()) {
      // Deploy a cesc --bundle directory. manifest.txt lines are
      // "chunk <64-hex-key> <file>", "table <64-hex-key> <file> [root]"
      // and one "boot - boot.bin"; comments start with '#'. Chunks and
      // tables are created at their manifest keys first, the boot loader
      // last under the user-chosen id. A block that exists is reused only if
      // its content is the same: the keys come from the content, but the
      // ledger lets anyone make any asset at a free key.
      std::filesystem::path dir(bundle_dir_arg);
      std::ifstream mf(dir / "manifest.txt");
      if (!mf) {
        std::cerr << "Deploy Failed: cannot read "
                  << (dir / "manifest.txt").string() << "\n";
        return 1;
      }
      auto readBlock = [&](const std::string& file) -> AssetData {
        std::ifstream f(dir / file, std::ios::binary);
        AssetData d{};
        if (!f.read(reinterpret_cast<char*>(d.data()),
                    static_cast<std::streamsize>(d.size())) ||
            f.peek() != std::ifstream::traits_type::eof())
          throw std::runtime_error("bundle block " + file + " is not exactly " +
                                   std::to_string(d.size()) + " bytes");
        return d;
      };
      uint64_t created = 0, reused = 0;
      std::string line, bootFile;
      while (std::getline(mf, line)) {
        if (line.empty() || line[0] == '#') continue;
        std::istringstream ls(line);
        std::string kind, keyHex, file;
        ls >> kind >> keyHex >> file;
        if (kind == "boot") {
          bootFile = file;
          continue;
        }
        if ((kind != "chunk" && kind != "table") || file.empty()) {
          std::cerr << "Deploy Failed: bad manifest line: " << line << "\n";
          return 1;
        }
        const auto key = parseAssetKey(keyHex);
        const AssetData block = readBlock(file);
        uint8_t rc = cc.createAsset(key, block, asset_days_arg);
        if (rc == CES_OK) {
          ++created;
        } else if (rc == CES_ERROR_ASSET_EXISTS) {
          HashPrefix owner{};
          AssetData there{};
          uint16_t balance = 0;
          uint32_t price = 0;
          rc = cc.queryAsset(key, owner, there, balance, price);
          if (rc != CES_OK) {
            std::cerr << "Deploy Failed: cannot read " << kind << " " << file << " ("
                      << keyHex << "): " << errorString(rc) << "\n";
            return 1;
          }
          if (there != block) {
            std::cerr << "Deploy Failed: another asset is at the key of " << kind << " "
                      << file << " (" << keyHex << "). Make the bundle with another --salt.\n";
            return 1;
          }
          if (owner != cc.getMyId() && !isAssetImmutable(balance)) {
            std::cerr << "Deploy Failed: " << kind << " " << file << " (" << keyHex
                      << ") belongs to another account, which can change your code later. "
                         "Make the bundle with another --salt.\n";
            return 1;
          }
          if (assetDays(balance) < asset_days_arg)
            std::cerr << "Warning: " << kind << " " << file << " has only "
                      << assetDays(balance) << " prepaid days left; cesh asset fund "
                      << keyHex << " --days N adds some\n";
          ++reused;
        } else {
          std::cerr << "Deploy Failed: " << kind << " " << file << " ("
                    << keyHex << "): " << errorString(rc) << "\n";
          return 1;
        }
      }
      if (bootFile.empty()) {
        std::cerr << "Deploy Failed: manifest has no boot line\n";
        return 1;
      }
      uint8_t rc = cc.createAsset(parseAssetKey(asset_id_arg),
                                  readBlock(bootFile), asset_days_arg);
      if (rc != CES_OK) {
        std::cerr << "Deploy Failed: boot asset '" << asset_id_arg
                  << "': " << errorString(rc) << "\n";
        return 1;
      }
      if (g_quiet) {
        std::cout << "{\"boot\":\"" << jesc(asset_id_arg)
                  << "\",\"blocksCreated\":" << created
                  << ",\"blocksReused\":" << reused << "}\n";
      } else {
        print_header("Bundle Deployed");
        print_field("Boot Asset", asset_id_arg);
        print_field("Blocks Created", created);
        print_field("Blocks Reused", reused);
        print_field("Days", asset_days_arg);
        std::cout << "Success.\n";
      }

    } else if (cmd_asq->parsed()) {
      auto aid = parseAssetKey(asset_id_arg);
      std::vector<AssetEntry> vec;
      uint8_t rc = cc.queryAssetSigned(aid, 0, vec);
      if (rc == CES_OK && !vec.empty()) {
        const auto& a = vec[0];
        if (g_quiet) {
          std::cout << assetJson(asset_id_arg, a.ownerId, a.balance, a.price, a.content)
                    << "\n";
          return 0;
        }
        std::string flagsStr;
        if (isAssetPrivate(a.balance))   flagsStr += " private";
        if (isAssetOwned(a.balance))     flagsStr += " asset-owned";
        if (isAssetImmutable(a.balance)) flagsStr += " immutable";
        if (isAssetOwnerPays(a.balance)) flagsStr += " owner-pays";
        print_header("Asset (Signed)");
        print_field("Query ID", asset_id_arg);
        print_field("Owner ID", hashPrefixToString(a.ownerId));
        print_field("Balance", std::to_string(assetDays(a.balance)) + " days" + flagsStr);
        print_field("Price", a.price == 0 ? std::string("not for sale")
                                         : std::to_string(a.price) + " credits");
        print_field("Content", contentToDisplayString(a.content));
        std::cout << std::endl;
      } else {
        std::cerr << "Query Failed: " << errorString(rc) << "\n";
        return 1;
      }
    }
      return 0;
    };

    // ---- handleFile handler ----
    auto handleFile = [&]() -> int {
    // The keys of the file `fkey` from its scan file, or none after an error
    // message. Two names can have one scan file ("a/b" and "a_b"), so the first
    // key must be the one of this file.
    auto loadScan = [&](const minx::Hash& fkey, const std::string& scanPath) {
      auto keys = readRamfileScan(scanPath);
      if (!keys.empty() && keys[0] == fkey) return keys;
      if (keys.empty())
        std::cerr << "Error: scan file not found: " << scanPath << "\n";
      else
        std::cerr << "Error: " << scanPath << " is the scan of another file.\n";
      std::cerr << "Run 'cesh ramfile scan " << file_key_arg << "' first.\n";
      keys.clear();
      return keys;
    };
    if (cmd_fp->parsed()) {
      auto fkey = parseAssetKey(file_key_arg);
      // file_composed_data was built by the --in callback (inAppender).
      auto& fileData = file_composed_data;

      size_t numChunks = fileData.empty() ? 0
        : (fileData.size() + RAMFILE_CHUNK_DATA_SIZE - 1) / RAMFILE_CHUNK_DATA_SIZE;

      uint8_t rc = ramfilePut(cc, fkey, fileData.data(), fileData.size(),
                            file_days_arg,
                            reinterpret_cast<const uint8_t*>(file_meta_arg.data()),
                            file_meta_arg.size(),
                            [&](size_t done, size_t total) {
                              std::cout << "\r  " << done << "/" << total
                                        << " chunks" << std::flush;
                            });
      std::cout << "\n";
      if (rc == CES_OK) {
        print_header("File Uploaded");
        print_field("Key", file_key_arg);
        print_field("Size", std::to_string(fileData.size()) + " bytes");
        print_field("Chunks", numChunks);
        print_field("Days", file_days_arg);
        std::cout << "Success.\n";
      } else {
        std::cerr << "Upload Failed: " << errorString(rc) << "\n";
        return 1;
      }

    } else if (cmd_ft->parsed()) {
      auto fkey = parseAssetKey(file_key_arg);
      uint8_t rc = ramfilePut(cc, fkey, nullptr, 0, file_days_arg,
                            reinterpret_cast<const uint8_t*>(file_meta_arg.data()),
                            file_meta_arg.size());
      if (rc == CES_OK) {
        print_header("File Created");
        print_field("Key", file_key_arg);
        print_field("Days", file_days_arg);
        std::cout << "Success.\n";
      } else {
        std::cerr << "Touch Failed: " << errorString(rc) << "\n";
        return 1;
      }

    } else if (cmd_fg->parsed()) {
      auto fkey = parseAssetKey(file_key_arg);
      ces::Bytes fileData;
      RamfileHeader header;
      bool mismatch = false;
      uint8_t rc = ramfileGet(cc, fkey, fileData, &header, &mismatch);
      if (rc == CES_OK) {
        if (!writeLocalFile(file_path_arg, fileData)) return 1;
        print_header("File Downloaded");
        print_field("Key", file_key_arg);
        print_field("Size", std::to_string(fileData.size()) + " bytes");
        if (mismatch && g_quiet)
          std::cerr << "Warning: SHA256 mismatch (file may be dirty)\n";
        else if (mismatch)
          print_field("WARNING", "SHA256 mismatch (file may be dirty)");
        std::cout << "Success.\n";
      } else {
        std::cerr << "Download Failed: " << errorString(rc) << "\n";
        return 1;
      }

    } else if (cmd_fi->parsed()) {
      auto fkey = parseAssetKey(file_key_arg);
      HashPrefix owner;
      AssetData headContent;
      uint16_t headBalance = 0;
      uint32_t headPrice = 0;
      uint8_t rc = cc.queryAsset(fkey, owner, headContent, headBalance, headPrice);
      if (rc != CES_OK) {
        std::cerr << "Info Failed: " << errorString(rc) << "\n";
        return 1;
      }
      auto header = parseRamfileHeader(headContent);
      if (!header.valid) {
        std::cerr << "Error: not a file (bad magic)\n";
        return 1;
      }
      print_header("File Info");
      print_field("Key", file_key_arg);
      print_field("Size", std::to_string(header.fileSize) + " bytes");
      print_field("SHA256", ces::bytesToHex(header.contentHash));
      if (header.createdTime)
        print_field("Created", std::to_string(header.createdTime) + " us");
      if (header.modifiedTime)
        print_field("Modified", std::to_string(header.modifiedTime) + " us");
      print_field("Head Days", assetDays(headBalance));
      // Display metadata if non-empty
      size_t metaLen = 0;
      for (size_t i = 0; i < RAMFILE_HEAD_META_SIZE; ++i)
        if (header.metadata[i]) metaLen = i + 1;
      if (metaLen > 0) {
        bool isText = true;
        for (size_t i = 0; i < metaLen; ++i)
          if (header.metadata[i] < 32 || header.metadata[i] > 126)
            isText = false;
        if (isText)
          print_field("Metadata",
            std::string(reinterpret_cast<const char*>(header.metadata.data()), metaLen));
        else
          print_field("Metadata", std::to_string(metaLen) + " bytes (binary)");
      }

    } else if (cmd_fr->parsed()) {
      auto fkey = parseAssetKey(file_key_arg);
      auto scanPath = buildRamfileScanFilename(fkey, server_arg);
      auto keys = loadScan(fkey, scanPath);
      if (keys.empty()) return 1;
      uint64_t len = file_length_arg;
      if (len == 0) len = UINT64_MAX; // read all from offset
      ces::Bytes got;
      uint8_t rc = ramfileRead(cc, keys, file_offset_arg, len, got);
      if (rc != CES_OK) {
        std::cerr << "Read Failed: " << errorString(rc) << "\n";
        return 1;
      }
      if (!file_outfile_arg.empty()) {
        if (!writeLocalFile(file_outfile_arg, got)) return 1;
        print_header("File Read");
        print_field("Bytes", got.size());
        print_field("Output", file_outfile_arg);
      } else if (file_hex_output) {
        std::cout << ces::bytesToHex(got) << "\n";
        if (!dataWritten()) return 1;
      } else {
        ces::platform::setStdoutBinary();
        std::cout.write(reinterpret_cast<const char*>(got.data()), got.size());
        if (!dataWritten()) return 1;
      }

    } else if (cmd_fw->parsed()) {
      auto fkey = parseAssetKey(file_key_arg);
      auto scanPath = buildRamfileScanFilename(fkey, server_arg);
      auto keys = loadScan(fkey, scanPath);
      if (keys.empty()) return 1;
      auto& wdata = file_composed_data;
      if (wdata.empty()) {
        std::cerr << "Error: specify --in <text|text:T|hex:XX|file:path>\n"; return 1;
      }
      uint8_t rc = ramfileWrite(cc, keys, file_offset_arg, wdata.data(), wdata.size());
      if (rc == CES_OK) {
        print_header("File Written");
        print_field("Offset", file_offset_arg);
        print_field("Bytes", wdata.size());
        std::cout << "Success.\n";
      } else {
        std::cerr << "Write Failed: " << errorString(rc) << "\n";
        return 1;
      }

    } else if (cmd_fa->parsed()) {
      auto fkey = parseAssetKey(file_key_arg);
      auto scanPath = buildRamfileScanFilename(fkey, server_arg);
      auto keys = loadScan(fkey, scanPath);
      if (keys.empty()) return 1;
      auto& adata = file_composed_data;
      if (adata.empty()) {
        std::cerr << "Error: specify --in <text|text:T|hex:XX|file:path>\n"; return 1;
      }

      // Append is the composition of
      // (1) ramfileResize to grow the declared size (allocating new
      // chunks via the current chain's tail if needed) and (2)
      // ramfileWrite to place the appended bytes into the newly-grown
      // region. Read the current declared size from the head first
      // so we know where to start writing.
      HashPrefix headOwner;
      AssetData headContent;
      uint16_t headBalance = 0;
      uint32_t headPrice = 0;
      uint8_t rc = cc.queryAsset(keys[0], headOwner, headContent,
                                 headBalance, headPrice);
      if (rc != CES_OK) {
        std::cerr << "Append Failed (query head): "
                  << errorString(rc) << "\n";
        return 1;
      }
      RamfileHeader hdr = parseRamfileHeader(headContent);
      if (!hdr.valid) {
        std::cerr << "Append Failed: head is not a valid file header\n";
        return 1;
      }
      uint64_t oldSize = hdr.fileSize;

      rc = ramfileResize(cc, keys, oldSize + adata.size(), file_days_arg);
      if (rc != CES_OK) {
        std::cerr << "Append Failed (resize): "
                  << errorString(rc) << "\n";
        return 1;
      }

      rc = ramfileWrite(cc, keys, oldSize, adata.data(), adata.size());
      if (rc == CES_OK) {
        // Update scan file with new keys (resize may have added chunks).
        writeRamfileScan(scanPath, keys);
        print_header("File Appended");
        print_field("Bytes added", adata.size());
        print_field("Total chunks", keys.size() - 1);
        std::cout << "Success.\n";
      } else {
        std::cerr << "Append Failed (write): "
                  << errorString(rc) << "\n";
        // Take the size back, or the next append starts behind a hole. The new
        // chunks stay as capacity.
        const uint8_t back = ramfileResize(cc, keys, oldSize, file_days_arg);
        writeRamfileScan(scanPath, keys);
        if (back != CES_OK)
          std::cerr << "The file now has a wrong size (" << errorString(back)
                    << "). Before the next append, run: cesh ramfile resize "
                    << file_key_arg << " " << oldSize << "\n";
        return 1;
      }

    } else if (cmd_fz->parsed()) {
      auto fkey = parseAssetKey(file_key_arg);
      auto scanPath = buildRamfileScanFilename(fkey, server_arg);
      auto keys = loadScan(fkey, scanPath);
      if (keys.empty()) return 1;
      uint8_t rc = ramfileResize(cc, keys, file_newsize_arg, file_days_arg);
      if (rc == CES_OK) {
        writeRamfileScan(scanPath, keys);
        print_header("File Resized");
        print_field("Key", file_key_arg);
        print_field("New size", std::to_string(file_newsize_arg) + " bytes");
        print_field("Chunks", keys.size() - 1);
        std::cout << "Success.\n";
      } else {
        std::cerr << "Resize Failed: " << errorString(rc) << "\n";
        return 1;
      }

    } else if (cmd_fh->parsed()) {
      auto fkey = parseAssetKey(file_key_arg);
      uint8_t rc = ramfileRehash(cc, fkey);
      if (rc == CES_OK) {
        print_header("File Rehashed");
        print_field("Key", file_key_arg);
        std::cout << "Success.\n";
      } else {
        std::cerr << "Rehash Failed: " << errorString(rc) << "\n";
        if (rc == CES_ERROR_BUSY)
          std::cerr << "Another command changed the file in the meantime. Run rehash again.\n";
        return 1;
      }

    } else if (cmd_fs->parsed()) {
      auto fkey = parseAssetKey(file_key_arg);
      std::vector<minx::Hash> keys;
      uint8_t rc = ramfileScan(cc, fkey, keys);
      if (rc != CES_OK) {
        std::cerr << "Scan Failed: " << errorString(rc) << "\n";
        return 1;
      }
      auto scanPath = buildRamfileScanFilename(fkey, server_arg);
      writeRamfileScan(scanPath, keys);
      print_header("File Scanned");
      print_field("Key", file_key_arg);
      print_field("Assets", keys.size());
      print_field("Scan file", scanPath);
      std::cout << "Success.\n";

    } else if (cmd_ff->parsed()) {
      auto fkey = parseAssetKey(file_key_arg);
      auto scanPath = buildRamfileScanFilename(fkey, server_arg);
      auto keys = loadScan(fkey, scanPath);
      if (keys.empty()) return 1;
      uint8_t rc = ramfileFundFromScan(cc, keys, file_days_arg);
      if (rc == CES_OK) {
        writeRamfileScan(scanPath, keys);
        print_header("File Funded");
        print_field("Key", file_key_arg);
        print_field("Assets funded", keys.size());
        print_field("Days Added", file_days_arg);
        std::cout << "Success.\n";
      } else {
        std::cerr << "Fund Failed: " << errorString(rc) << "\n";
        return 1;
      }
    }
      return 0;
    };

    // Shared prologue for the L2 verb handlers (file / compute / mail / think):
    // take --rpc-port or the rpc port that the server announced, strip :port
    // from --server (that is the main CES port), and resolve the server pubkey
    // for response-sig verification with NO paid query (explicit --server-key
    // wins; otherwise reuse the key the free MINX handshake already learned
    // on connect). Returns false on a usage error (message printed).
    struct L2Target {
      std::string host;
      minx::Hash serverPk{};
      bool hasServerPk = false;
    };
    auto resolveL2Target = [&](const char* what, L2Target& out) -> bool {
      // With no --rpc-port, use the rpc port that the server announced in the
      // handshake of this session.
      if (rpcPort_arg == 0) rpcPort_arg = cc.getServerRpcPort();
      if (rpcPort_arg == 0) {
        std::cerr << "Error: " << what << " needs the server's rpc port, and the "
                     "server did not announce one. Give --rpc-port.\n";
        return false;
      }
      out.host = server_arg;
      auto colon = out.host.rfind(':');
      if (colon != std::string::npos) out.host = out.host.substr(0, colon);
      if (out.host.empty()) out.host = "localhost";
      if (!server_key_arg.empty()) {
        try {
          minx::stringToHash(out.serverPk, server_key_arg);
          out.hasServerPk = true;
        } catch (...) {
          std::cerr << "Error: bad --server-key hex\n";
          return false;
        }
      } else {
        out.serverPk = cc.getServerKey();
        minx::Hash zero{};
        out.hasServerPk = (out.serverPk != zero);
      }
      return true;
    };

    // A remote path for the L2 verbs: a bare name is /h/<signer>/<name>, and
    // /h/@N/... is the home of wallet key @N.
    auto remotePath = [&](const std::string& raw) {
      return remoteFilePath(wallet, actorKey.getPublicKeyHexStr(), raw);
    };

    // The clients of the L2 commands. The command runs, and then its client
    // ends the channel with the server (ended).
    CesFileClient cfc;
    CesComputeClient cc2;
    CesMailClient mc;
    CesThinkClient tc;
    CesAuditClient ac;
    auto ended = [](int code, auto& client) {
      client.disconnect();
      return code;
    };

    // ---- handleDiskFile handler (L2 disk-backed file store) ----
    auto handleDiskFile = [&]() -> int {
      // `put` looks at its content before any request, so a bad local file
      // costs nothing. A normal file goes out in chunks. "-" is stdin, as "-" is
      // stdout for `get`. A terminal would wait silently for Ctrl-D, so stdin
      // must be a pipe or a file.
      ces::Bytes putBytes;
      uint64_t putFileSize = 0;   // of a normal file that is not in putBytes
      if (cmd_dfp->parsed()) {
        if (df_local_arg == "-") {
          if (ces::platform::isStdinTty()) {
            std::cerr << "Error: stdin is a terminal. Pipe the content in,"
                         " or give a local file.\n";
            return 1;
          }
          ces::platform::setStdinBinary();
          putBytes.assign(std::istreambuf_iterator<char>(std::cin),
                          std::istreambuf_iterator<char>());
        } else {
          std::ifstream in(df_local_arg, std::ios::binary);
          if (!in) {
            std::cerr << "Error: cannot open local file: " << df_local_arg
                      << "\n";
            return 1;
          }
          std::error_code ec;
          if (std::filesystem::is_regular_file(df_local_arg, ec))
            putFileSize = std::filesystem::file_size(df_local_arg, ec);
          if (ec) putFileSize = 0;
          // A pipe has no size before its end, and a file of /proc says 0.
          if (putFileSize == 0)
            putBytes.assign(std::istreambuf_iterator<char>(in),
                            std::istreambuf_iterator<char>());
        }
        if (putFileSize == 0 && putBytes.empty()) {
          std::cerr << "Error: " << (df_local_arg == "-" ? "stdin" : df_local_arg)
                    << " is empty. A file has at least 1 byte.\n";
          return 1;
        }
      }

      L2Target tgt;
      if (!resolveL2Target("file", tgt)) return 1;
      auto& [host, serverPk, hasServerPk] = tgt;
      if (!hasServerPk) {
        std::cerr << "Warn: no server key; response sig verification disabled.\n";
      }

      auto normalizePath = remotePath;

      // Before the connect, so that the bind refuses a server with another key.
      if (hasServerPk) cfc.setServerPubkey(serverPk);
      uint8_t rc = cfc.connect(host, rpcPort_arg, actorKey);
      if (rc != CES_OK) {
        printConnectFailed("file-store", rc);
        return 1;
      }

      // ---- put ----
      if (cmd_dfp->parsed()) {
        std::string remote = normalizePath(df_remote_arg);
        const minx::Hash signer = actorKey.getPublicKeyAsHash();
        std::string localErr;
        const DiskPut put = putFileSize > 0
          ? putDiskFileFrom([&cc]() -> CesClient& { return cc; }, cfc, signer, remote,
                            df_local_arg, df_deposit_arg, localErr)
          : putDiskFile(cc, cfc, signer, remote, putBytes, df_deposit_arg);
        if (!localErr.empty()) {
          std::cerr << "Error: " << localErr
                    << (put.changed ? "; the file on the server is not complete" : "") << "\n";
          return 1;
        }
        if (put.rc != CES_OK) {
          std::cerr << "Error: " << put.what << " failed: " << errorString(put.rc) << "\n";
          printZoneNameHint(put.rc, remote);
          return 1;
        }

        // Re-STAT for final info.
        CesFileClient::StatInfo fi;
        if (cfc.stat(remote, fi) == CES_OK) {
          print_header("File Uploaded");
          print_field("Remote", remote);
          print_field("Size", fi.size);
          print_field("Balance", fi.fileBalance);
          print_field("Price/KB", fi.pricePerKb);
          std::cout << std::endl;
        } else {
          std::cout << "File uploaded ("
                    << (putFileSize > 0 ? putFileSize : putBytes.size()) << " bytes) to "
                    << remote << "\n";
        }
        return 0;
      }

      // ---- get ----
      if (cmd_dfg->parsed()) {
        std::string remote = normalizePath(df_remote_arg);
        CesFileClient::StatInfo info;
        uint8_t srcRc = cfc.stat(remote, info);
        if (srcRc != CES_OK) {
          std::cerr << "Error: STAT failed: " << errorString(srcRc) << "\n";
          return 1;
        }

        // The price that cesh shows holds for each read, because its owner can change
        // it at any time. The owner pays no price, and in /s/ nobody does.
        std::optional<uint64_t> maxPrice;
        if (info.ownerPubkey != actorKey.getPublicKeyAsHash() && remote.rfind("/s/", 0) != 0) {
          maxPrice = std::min(df_max_price_arg, info.pricePerKb);
          if (info.pricePerKb > 0)
            std::cerr << "This file costs " << info.pricePerKb
                      << " raw for each KB (1 credit = 100000000 raw), and it has "
                      << info.size / 1024 + (info.size % 1024 != 0) << " KB.\n";
        }

        // To stdout (the data-pipe form), write chunks as they arrive:
        // the file grows, so a watcher can stat it for live progress. On failure
        // exit nonzero so the caller discards its own partial.
        const bool toStdout = df_local_arg.empty() || df_local_arg == "-";
        if (toStdout) ces::platform::setStdoutBinary();
        const DiskGet got = toStdout
          ? getDiskFile(cfc, remote, info.size,
                        [](const ces::Bytes& chunk) {
                          std::cout.write(reinterpret_cast<const char*>(chunk.data()),
                                          static_cast<std::streamsize>(chunk.size()));
                          return static_cast<bool>(std::cout);
                        }, maxPrice)
          : getDiskFileTo(cfc, remote, info.size, df_local_arg, maxPrice);
        if (!got.ok()) {
          std::cerr << "Error: " << got.what
                    << (got.rc != CES_OK ? std::string(": ") + errorString(got.rc) : "") << "\n";
          return 1;
        }
        if (toStdout) return dataWritten() ? 0 : 1;

        print_header("File Downloaded");
        print_field("Remote", remote);
        print_field("Local", df_local_arg);
        print_field("Size", info.size);
        print_field("Balance", info.fileBalance);
        std::cout << std::endl;
        return 0;
      }

      // ---- stat ----
      if (cmd_dfs->parsed()) {
        std::string remote = normalizePath(df_remote_arg);
        CesFileClient::StatInfo info;
        uint8_t srcRc = cfc.stat(remote, info);
        if (srcRc != CES_OK) {
          std::cerr << "STAT Failed: " << errorString(srcRc) << "\n";
          return 1;
        }
        if (g_quiet) {
          std::cout << fileStatJson(remote, info) << "\n";
          return 0;
        }
        print_header("File Info");
        print_field("Remote", remote);
        print_field("Owner", minx::hashToString(info.ownerPubkey));
        print_field("Size", info.size);
        print_field("Balance", info.fileBalance);
        print_field("Price/KB", info.pricePerKb);
        print_field("Created", info.createdUs);
        print_field("Modified", info.modifiedUs);
        std::cout << std::endl;
        return 0;
      }

      // ---- rm ----
      if (cmd_dfrm->parsed()) {
        std::string remote = normalizePath(df_remote_arg);
        uint64_t refunded = 0;
        uint8_t drc = cfc.deleteFile(remote, refunded);
        if (drc != CES_OK) {
          std::cerr << "Error: delete failed: " << errorString(drc) << "\n";
          return 1;
        }
        print_header("File Deleted");
        print_field("Remote", remote);
        print_field("Refunded", refunded);
        std::cout << std::endl;
        return 0;
      }

      // ---- deposit ----
      if (cmd_dfd->parsed()) {
        std::string remote = normalizePath(df_remote_arg);
        uint64_t newBal = 0;
        std::optional<uint64_t> targetOpt;
        if (opt_dftarget->count() > 0) {
          std::vector<ServerInfoEntry> bEntries;
          uint8_t brc = cc.queryBuiltinInfo("file", bEntries);
          if (brc != CES_OK) {
            std::cerr << "Error: cannot verify deposit --target support: "
                      << errorString(brc) << "\n";
            return 1;
          }
          bool hasTarget = false;
          for (const auto& e : bEntries) {
            if (e.key == "depositTarget" && e.value == "1") {
              hasTarget = true;
              break;
            }
          }
          if (!hasTarget) {
            std::cerr << "Error: deposit --target is not supported by this server\n";
            return 1;
          }
          targetOpt = df_target_arg;
        }
        uint8_t drc = cfc.deposit(remote, df_amount_arg, newBal, targetOpt);
        if (drc != CES_OK) {
          std::cerr << "Error: deposit failed: " << errorString(drc) << "\n";
          return 1;
        }
        if (g_quiet) {
          std::cout << "{\"remote\":\"" << jesc(remote)
                    << "\",\"balance\":" << newBal << "}\n";
          return 0;
        }
        print_header("File Deposit");
        print_field("Remote", remote);
        print_field("Balance", newBal);
        std::cout << std::endl;
        return 0;
      }

      // ---- seal (atomic CAS promote to /p/cas/<sha256>) ----
      if (cmd_dfseal->parsed()) {
        std::string remote = normalizePath(df_remote_arg);
        std::string casPath;
        minx::Hash sha{};
        uint64_t newBal = 0;
        bool dedup = false;
        uint8_t src = cfc.sealCas(remote, casPath, sha, newBal, dedup);
        if (src != CES_OK) {
          std::cerr << "Error: seal failed: " << errorString(src) << "\n";
          return 1;
        }
        if (g_quiet) {
          std::cout << "{\"remote\":\"" << jesc(casPath)
                    << "\",\"sha256\":\"" << minx::hashToString(sha)
                    << "\",\"balance\":" << newBal
                    << ",\"deduplicated\":" << (dedup ? "true" : "false") << "}\n";
          return 0;
        }
        print_header("File Sealed (CAS)");
        print_field("Remote", casPath);
        print_field("SHA-256", minx::hashToString(sha));
        print_field("Balance", newBal);
        print_field("Deduplicated", dedup ? "yes" : "no");
        std::cout << std::endl;
        return 0;
      }

      // ---- withdraw ----
      if (cmd_dfw->parsed()) {
        std::string remote = normalizePath(df_remote_arg);
        uint64_t newBal = 0;
        uint8_t wrc = cfc.withdraw(remote, df_amount_arg, newBal);
        if (wrc != CES_OK) {
          std::cerr << "Error: withdraw failed: " << errorString(wrc) << "\n";
          return 1;
        }
        print_header("File Withdraw");
        print_field("Remote", remote);
        print_field("Balance", newBal);
        std::cout << std::endl;
        return 0;
      }

      // ---- set-price ----
      if (cmd_dfsp->parsed()) {
        std::string remote = normalizePath(df_remote_arg);
        uint64_t newPrice = 0;
        uint8_t src = cfc.setPrice(remote, df_price_arg, newPrice);
        if (src != CES_OK) {
          std::cerr << "Error: set-price failed: " << errorString(src)
                    << "\n";
          return 1;
        }
        print_header("File Price Updated");
        print_field("Remote", remote);
        print_field("Price/KB", newPrice);
        std::cout << std::endl;
        return 0;
      }

      std::cerr << "Unknown file subcommand.\n";
      return 1;
    };

    // ---- handleCompute handler ----
    auto handleCompute = [&]() -> int {
      L2Target tgt;
      if (!resolveL2Target("compute", tgt)) return 1;
      auto& [host, serverPk, hasServerPk] = tgt;

      auto normalizePath = remotePath;

      if (hasServerPk) cc2.setServerPubkey(serverPk);
      uint8_t rc = cc2.connect(host, rpcPort_arg, actorKey);
      if (rc != CES_OK) {
        printConnectFailed("compute", rc);
        return 1;
      }

      if (cmd_clau->parsed()) {
        std::string remote = normalizePath(compute_path_arg);
        uint64_t id = 0, startedAt = 0;
        uint8_t lrc = cc2.launch(remote, id, startedAt);
        if (lrc != CES_OK) {
          std::cerr << "LAUNCH Failed: " << errorString(lrc) << "\n";
          return 1;
        }
        if (g_quiet) {
          std::cout << "{\"pid\":" << id
                    << ",\"startedAtUs\":" << startedAt << "}\n";
          return 0;
        }
        print_header("Compute Launched");
        print_field("Remote", remote);
        print_field("Instance", id);
        print_field("StartedAt", startedAt);
        std::cout << std::endl;
        return 0;
      }

      if (cmd_ckil->parsed()) {
        uint8_t krc = cc2.kill(compute_pid_arg);
        if (krc != CES_OK) {
          std::cerr << "KILL Failed: " << errorString(krc) << "\n";
          return 1;
        }
        if (g_quiet) {
          std::cout << "{\"pid\":" << compute_pid_arg
                    << ",\"killed\":true}\n";
          return 0;
        }
        print_header("Compute Killed");
        print_field("Instance", compute_pid_arg);
        std::cout << std::endl;
        return 0;
      }

      if (cmd_cps->parsed()) {
        std::vector<CesComputeClient::InstanceInfo> list;
        uint8_t prc = cc2.list(list);
        if (prc != CES_OK) {
          std::cerr << "LIST Failed: " << errorString(prc) << "\n";
          return 1;
        }
        if (g_quiet) {
          std::cout << "[";
          for (size_t i = 0; i < list.size(); ++i)
            std::cout << (i ? "," : "") << instanceJson(list[i]);
          std::cout << "]\n";
          return 0;
        }
        print_header("Compute Instances");
        if (list.empty()) {
          std::cout << "  (none)\n";
        } else {
          for (auto& e : list) {
            print_field("Instance",    e.pid);
            print_field("Remote",      termSafe(e.sourceName));
            print_field("StartedAt",   e.startedAtUs);
            print_field("FileBalance", e.fileBalance);
            print_field("CpuBp",       e.cpuBasisPoints);
            print_field("RssBytes",    e.rssBytes);
            print_field("ClientPort",  e.clientPort);
            print_field("RpcPort",     e.rpcPort);
            print_field("ProgramKey",  ces::bytesToHex(e.programPubkey));
            std::cout << "  --\n";
          }
        }
        std::cout << std::endl;
        return 0;
      }

      if (cmd_cst->parsed()) {
        CesComputeClient::InstanceInfo info;
        uint8_t src = cc2.stat(compute_pid_arg, info);
        if (src != CES_OK) {
          std::cerr << "STAT Failed: " << errorString(src) << "\n";
          return 1;
        }
        if (g_quiet) {
          std::cout << instanceJson(info) << "\n";
          return 0;
        }
        print_header("Compute Status");
        print_field("Instance",    info.pid);
        print_field("Remote",      termSafe(info.sourceName));
        print_field("StartedAt",   info.startedAtUs);
        print_field("FileBalance", info.fileBalance);
        print_field("CpuBp",       info.cpuBasisPoints);
        print_field("RssBytes",    info.rssBytes);
        print_field("ClientPort",  info.clientPort);
        print_field("RpcPort",     info.rpcPort);
        print_field("ProgramKey",  ces::bytesToHex(info.programPubkey));
        std::cout << std::endl;
        return 0;
      }

      if (cmd_cinst->parsed()) {
        std::vector<CesComputeClient::InstanceInfo> insts;
        std::string remote = normalizePath(compute_path_arg);
        uint8_t src = cc2.instances(remote, insts);
        if (src != CES_OK) {
          std::cerr << "INSTANCES Failed: " << errorString(src) << "\n";
          return 1;
        }
        if (g_quiet) {
          // JSON array with ports — the form the web gateway consumes.
          std::cout << "[";
          for (size_t i = 0; i < insts.size(); ++i)
            std::cout << (i ? "," : "") << instanceJson(insts[i], /*withBalance=*/false);
          std::cout << "]\n";
          return 0;
        }
        // Human mode: one id per line, no header — pipeable into
        // `head -1 | xargs cesh dial`. (Ports are in the -q JSON or stat.)
        for (auto& e : insts) std::cout << e.pid << "\n";
        return 0;
      }

      if (cmd_ccall->parsed()) {
        ces::Bytes reply;
        // A call has no time limit, so Ctrl+C hangs up on it.
        std::atomic<bool> ended{false};
        ces::WaitPoint callEnd;
        std::thread hangUp([&] {
          while (!ended.load()) {
            if (interrupted()) return cc2.cancel();
            callEnd.waitFor(1000, [&] { return ended.load(); });
          }
        });
        uint64_t numPid = 0;
        uint8_t crc = CES_ERROR_INTERNAL;
        if (parseNumericPid(compute_call_target_arg, numPid)) {
          crc = cc2.call(numPid, compute_value_arg, compute_memo_data, reply);
        } else {
          crc = cc2.callByName(compute_call_target_arg, compute_value_arg,
                               compute_memo_data, reply);
        }
        ended = true;
        callEnd.notify();
        hangUp.join();
        if (crc != CES_OK) {
          std::cerr << "CALL Failed: " << errorString(crc) << "\n";
          return 1;
        }
        // Reply is data: --out to a file (binary-safe), --hex as a hex string,
        // else raw to stdout (same convention as `file read`).
        if (!compute_out_arg.empty()) {
          if (!writeLocalFile(compute_out_arg, reply)) {
            // The call is paid, so do not lose its reply.
            ces::platform::setStdoutBinary();
            std::cout.write(reinterpret_cast<const char*>(reply.data()),
                            static_cast<std::streamsize>(reply.size()));
            return 1;
          }
          if (!g_quiet) {
            print_header("Compute Call");
            print_field("Target",   compute_call_target_arg);
            print_field("Paid",     compute_value_arg);
            print_field("Bytes",    reply.size());
            print_field("Output",   compute_out_arg);
          }
        } else if (compute_hex_output) {
          std::cout << ces::bytesToHex(reply) << "\n";
          if (!dataWritten()) return 1;
        } else {
          ces::platform::setStdoutBinary();
          std::cout.write(reinterpret_cast<const char*>(reply.data()),
                          static_cast<std::streamsize>(reply.size()));
          if (!dataWritten()) return 1;
        }
        return 0;
      }

      if (cmd_csvc->parsed()) {
        // One code stands for two steps when the command also starts the service.
        // The first step can be done, so say how the service is now.
        auto showStateAfterFailure = [&](const std::string& target) {
          CesComputeClient::ServiceResolveInfo now;
          if (cc2.resolve(target, now) != CES_OK || !now.exists || !now.isService ||
              now.ownerPubkey != actorKey.getPublicKeyAsHash())
            return;
          std::cerr << "The service " << termSafe(now.path) << " exists, with the code "
                    << termSafe(now.codePath) << ". ";
          if (now.pid != 0)
            std::cerr << "It runs with the pid " << now.pid << ".\n";
          else
            std::cerr << "It does not run now. When the cause is gone, start it with "
                         "cesh compute service start " << termSafe(now.path) << "\n";
          if (now.lowBalance)
            std::cerr << "Its wallet has too few credits for a start; add some with "
                         "cesh file deposit " << termSafe(now.path) << " <raw>\n";
        };
        if (cmd_csvc_create->parsed()) {
          CesComputeClient::ServiceCreateParams p;
          p.path = (svc_target_arg.rfind("/", 0) == 0)
                     ? normalizePath(svc_target_arg) : svc_target_arg;
          p.codePath = (svc_code_arg.rfind("/", 0) == 0)
                         ? normalizePath(svc_code_arg) : svc_code_arg;
          p.initialDeposit = svc_deposit_arg;
          p.idleSleepS = svc_idle_sleep_arg;
          p.memMax = svc_mem_max_arg;
          p.pinCode = svc_pin_flag;
          p.unpinCode = svc_unpin_flag;
          p.autoStart = svc_start_flag;
          if (!svc_wake_arg.empty()) {
            if (!parseWakePolicy(svc_wake_arg, p.wakePolicy)) {
              std::cerr << "Error: invalid --wake policy '" << svc_wake_arg
                        << "' (expected manual, wake_on_call).\n";
              return 1;
            }
          }
          if (!svc_tier_arg.empty()) {
            if (!parseServiceTier(svc_tier_arg, p.tier)) {
              std::cerr << "Error: invalid --tier '" << svc_tier_arg
                        << "' (expected micro, dedicated).\n";
              return 1;
            }
          }
          if (!svc_sha256_arg.empty()) {
            if (!parseHex32(svc_sha256_arg, p.codeSha256)) {
              std::cerr << "Error: --sha256 must be 64 hex characters.\n";
              return 1;
            }
          }
          CesComputeClient::ServiceCreateResult res;
          uint8_t src = cc2.serviceCreate(p, res);
          if (src != CES_OK) {
            std::cerr << "SERVICE_CREATE Failed: " << errorString(src) << "\n";
            printZoneNameHint(src, p.path);
            // Something was at the path before: this command made nothing.
            if (p.autoStart && src != CES_ERROR_PATH_CONFLICT && src != CES_ERROR_FILE_EXISTS)
              showStateAfterFailure(p.path);
            return 1;
          }
          if (g_quiet) {
            std::cout << serviceCreateJson(res) << "\n";
            return 0;
          }
          print_header("Compute Service Created");
          print_field("Service",    p.path);
          print_field("Code",       p.codePath);
          print_field("ProgramKey", ces::bytesToHex(res.programPubkey));
          if (isNonZeroSha(res.codeSha256))
            print_field("CodeSha256", ces::bytesToHex(res.codeSha256));
          print_field("Balance",    res.balance);
          if (res.pid > 0) print_field("Pid", res.pid);
          std::cout << std::endl;
          return 0;
        }

        if (cmd_csvc_resolve->parsed()) {
          CesComputeClient::ServiceResolveInfo info;
          uint8_t src = cc2.resolve(svc_target_arg, info);
          if (src != CES_OK) {
            std::cerr << "RESOLVE Failed: " << errorString(src) << "\n";
            return 1;
          }
          if (g_quiet) {
            std::cout << serviceResolveJson(info) << "\n";
            return info.exists ? 0 : 1;
          }
          if (!info.exists) {
            std::cerr << "Not found: " << svc_target_arg << "\n";
            return 1;
          }
          print_header("Compute Service Resolve");
          if (!info.redirect.empty()) {
            print_field("Redirect", termSafe(info.redirect));
            std::cout << std::endl;
            return 0;
          }
          print_field("Path",       termSafe(info.path));
          print_field("State",      serviceStateName(info.state));
          print_field("Kind",       info.isService ? "service" : "flat");
          print_field("Code",       termSafe(info.codePath));
          if (isNonZeroSha(info.codeSha256))
            print_field("CodeSha256", ces::bytesToHex(info.codeSha256));
          if (isNonZeroSha(info.runningCodeSha256) &&
              info.runningCodeSha256 != info.codeSha256)
            print_field("Running Code", ces::bytesToHex(info.runningCodeSha256));
          print_field("ProgramKey", ces::bytesToHex(info.programPubkey));
          print_field("Pid",        info.pid);
          print_field("PlexPort",   info.plexPort);
          print_field("RpcPort",    info.rpcPort);
          print_field("Listening",  info.acceptsConn ? "yes" : "no");
          print_field("WakePolicy", wakePolicyName(info.wakePolicy));
          print_field("CanWake",    info.canWake ? "yes" : "no");
          if (info.lowBalance)
            print_field("LowBalance", "yes");
          print_field("Tier",       serviceTierName(info.tier));
          if (!info.manifestName.empty())
            print_field("Manifest", termSafe(info.manifestName) + " " +
                                    termSafe(info.manifestVersion));
          if (!info.manifestDesc.empty())
            print_field("Description", termSafe(info.manifestDesc));
          std::cout << std::endl;
          return 0;
        }

        if (cmd_csvc_upgrade->parsed()) {
          CesComputeClient::ServiceUpdateParams p;
          p.target = svc_target_arg;
          if (!svc_code_arg.empty()) {
            p.updateCode = true;
            p.codePath = (svc_code_arg.rfind("/", 0) == 0)
                           ? normalizePath(svc_code_arg) : svc_code_arg;
          }
          if (!svc_sha256_arg.empty()) {
            if (!parseHex32(svc_sha256_arg, p.codeSha256)) {
              std::cerr << "Error: --sha256 must be 64 hex characters.\n";
              return 1;
            }
            p.updateCodeSha256 = true;
          }
          p.pinCode = svc_pin_flag;
          p.unpinCode = svc_unpin_flag;
          p.restart = !svc_no_restart_flag;
          CesComputeClient::ServiceUpdateResult res;
          uint8_t src = cc2.serviceUpdate(p, res);
          if (src != CES_OK) {
            std::cerr << "SERVICE_UPDATE Failed: " << errorString(src) << "\n";
            if (p.restart) showStateAfterFailure(p.target);
            return 1;
          }
          if (g_quiet) {
            std::cout << "{\"codeSha256\":\""
                      << (isNonZeroSha(res.codeSha256) ? ces::bytesToHex(res.codeSha256) : "")
                      << "\",\"pid\":" << res.pid
                      << ",\"startedAtUs\":" << res.startedAtUs << "}\n";
            return 0;
          }
          print_header("Compute Service Upgraded");
          print_field("Target", svc_target_arg);
          if (isNonZeroSha(res.codeSha256))
            print_field("CodeSha256", ces::bytesToHex(res.codeSha256));
          print_field("Pid", res.pid);
          std::cout << std::endl;
          return 0;
        }

        if (cmd_csvc_policy->parsed()) {
          CesComputeClient::ServiceUpdateParams p;
          p.target = svc_target_arg;
          if (!svc_wake_arg.empty()) {
            if (!parseWakePolicy(svc_wake_arg, p.wakePolicy)) {
              std::cerr << "Error: invalid --wake policy '" << svc_wake_arg
                        << "' (expected manual, wake_on_call).\n";
              return 1;
            }
            p.updateWakePolicy = true;
          }
          if (cmd_csvc_policy->count("--idle-sleep") > 0) {
            p.updateIdleSleepS = true;
            p.idleSleepS = svc_idle_sleep_arg;
          }
          if (!svc_tier_arg.empty()) {
            if (!parseServiceTier(svc_tier_arg, p.tier)) {
              std::cerr << "Error: invalid --tier '" << svc_tier_arg << "'.\n";
              return 1;
            }
            p.updateTier = true;
          }
          if (cmd_csvc_policy->count("--mem-max") > 0) {
            p.updateMemMax = true;
            p.memMax = svc_mem_max_arg;
          }
          p.restart = svc_restart_flag;
          CesComputeClient::ServiceUpdateResult res;
          uint8_t src = cc2.serviceUpdate(p, res);
          if (src != CES_OK) {
            std::cerr << "SERVICE_UPDATE Failed: " << errorString(src) << "\n";
            if (p.restart) showStateAfterFailure(p.target);
            return 1;
          }
          if (g_quiet) {
            std::cout << "{\"pid\":" << res.pid
                      << ",\"wakePolicy\":\"" << wakePolicyName(res.wakePolicy)
                      << "\",\"idleSleepS\":" << res.idleSleepS
                      << ",\"tier\":\"" << serviceTierName(res.tier)
                      << "\",\"memMax\":" << res.memMax << "}\n";
            return 0;
          }
          print_header("Compute Service Policy Updated");
          print_field("Target",     svc_target_arg);
          print_field("WakePolicy", wakePolicyName(res.wakePolicy));
          print_field("IdleSleepS", res.idleSleepS);
          print_field("Tier",       serviceTierName(res.tier));
          print_field("MemMax",     res.memMax);
          print_field("Pid",        res.pid);
          std::cout << std::endl;
          return 0;
        }

        if (cmd_csvc_start->parsed()) {
          uint64_t pid = 0, started = 0;
          uint8_t src = cc2.serviceStart(svc_target_arg, pid, started);
          if (src != CES_OK) {
            std::cerr << "SERVICE_START Failed: " << errorString(src) << "\n";
            return 1;
          }
          if (g_quiet) {
            std::cout << "{\"pid\":" << pid << ",\"startedAtUs\":" << started << "}\n";
            return 0;
          }
          print_header("Compute Service Started");
          print_field("Target",    svc_target_arg);
          print_field("Pid",       pid);
          print_field("StartedAt", started);
          std::cout << std::endl;
          return 0;
        }

        if (cmd_csvc_stop->parsed()) {
          bool wasRunning = false;
          uint8_t src = cc2.serviceStop(svc_target_arg, wasRunning);
          if (src != CES_OK) {
            std::cerr << "SERVICE_STOP Failed: " << errorString(src) << "\n";
            return 1;
          }
          if (g_quiet) {
            std::cout << "{\"stopped\":true,\"wasRunning\":"
                      << (wasRunning ? "true" : "false") << "}\n";
            return 0;
          }
          print_header("Compute Service Stopped");
          print_field("Target",     svc_target_arg);
          print_field("WasRunning", wasRunning ? "yes" : "no");
          std::cout << std::endl;
          return 0;
        }

        if (cmd_csvc_list->parsed()) {
          std::vector<CesComputeClient::ServiceInfo> svcs;
          uint8_t src = cc2.serviceList(svcs);
          if (src != CES_OK) {
            std::cerr << "SERVICE_LIST Failed: " << errorString(src) << "\n";
            return 1;
          }
          if (g_quiet) {
            std::cout << "[";
            for (size_t i = 0; i < svcs.size(); ++i)
              std::cout << (i ? "," : "") << serviceInfoJson(svcs[i]);
            std::cout << "]\n";
            return 0;
          }
          print_header("Compute Services");
          if (svcs.empty()) {
            std::cout << "  (none)\n";
          } else {
            for (const auto& s : svcs) {
              print_field("Path",       termSafe(s.path));
              print_field("Code",       termSafe(s.codePath));
              print_field("State",      serviceStateName(s.state));
              print_field("Pid",        s.pid);
              print_field("Balance",    s.balance);
              print_field("WakePolicy", wakePolicyName(s.wakePolicy));
              print_field("Tier",       serviceTierName(s.tier));
              print_field("ProgramKey", ces::bytesToHex(s.programPubkey));
              std::cout << "  --\n";
            }
          }
          std::cout << std::endl;
          return 0;
        }

        if (cmd_csvc_destroy->parsed()) {
          uint64_t refunded = 0;
          uint8_t src = cc2.serviceDestroy(svc_target_arg, refunded);
          if (src != CES_OK) {
            std::cerr << "SERVICE_DESTROY Failed: " << errorString(src) << "\n";
            return 1;
          }
          if (g_quiet) {
            std::cout << "{\"destroyed\":true,\"refunded\":" << refunded << "}\n";
            return 0;
          }
          print_header("Compute Service Destroyed");
          print_field("Target",   svc_target_arg);
          print_field("Refunded", refunded);
          std::cout << std::endl;
          return 0;
        }
      }

      std::cerr << "Unknown compute subcommand.\n";
      return 1;
    };

    // ---- handleAudit handler ----
    auto handleAudit = [&]() -> int {
      L2Target tgt;
      if (!resolveL2Target("audit", tgt)) return 1;
      auto& [host, serverPk, hasServerPk] = tgt;

      if (hasServerPk) ac.setServerPubkey(serverPk);
      uint8_t rc = ac.connect(host, rpcPort_arg, actorKey);
      if (rc != CES_OK) {
        printConnectFailed("audit", rc);
        return 1;
      }

      if (cmd_acaps->parsed()) {
        std::string capsJson;
        uint8_t crc = ac.caps(capsJson);
        if (crc != CES_OK) {
          std::cerr << "CAPS Failed: " << errorString(crc) << "\n";
          return 1;
        }
        std::cout << capsJson << "\n";
        return 0;
      }

      if (cmd_arun->parsed()) {
        std::string script;
        if (!audit_script_in.empty()) {
          script.assign(audit_script_in.begin(), audit_script_in.end());
        } else if (!audit_script_file.empty()) {
          std::ifstream f(audit_script_file, std::ios::binary);
          if (!f) {
            std::cerr << "Error: cannot read " << audit_script_file << "\n";
            return 1;
          }
          std::ostringstream ss;
          ss << f.rdbuf();
          script = ss.str();
        } else {
          if (ces::platform::isStdinTty()) {
            std::cerr << "Error: no audit script. Give a file path, --in, "
                         "or pipe it on stdin.\n";
            return 1;
          }
          ces::platform::setStdinBinary();
          script.assign(std::istreambuf_iterator<char>(std::cin),
                        std::istreambuf_iterator<char>());
        }
        AuditRunReply reply;
        uint8_t rrc = ac.run(script, reply);
        if (rrc != CES_OK) {
          std::cerr << "RUN Failed: " << errorString(rrc) << "\n";
          return 1;
        }
        if (g_quiet) {
          std::cout << reply.rawJson << "\n";
          return reply.ok ? 0 : 1;
        }
        print_header("Audit Run");
        print_field("Ok",          reply.ok ? "true" : "false");
        if (!reply.error.empty()) print_field("Error", termSafe(reply.error));
        print_field("Submitted",   reply.submitted ? "true" : "false");
        if (reply.submitted) {
          print_field("Verdict",     reply.verdict);
          print_field("Action",      reply.action);
          print_field("Stage",       reply.stage);
          print_field("Cached",      reply.cached ? "true" : "false");
          print_field("Charged",     reply.charged);
          print_field("Files Acted", reply.filesActed);
          if (!reply.detail.empty()) print_field("Detail", termSafe(reply.detail));
        }
        std::cout << std::endl;
        return reply.ok ? 0 : 1;
      }

      std::cerr << "Unknown audit subcommand.\n";
      return 1;
    };

    auto handleMail = [&]() -> int {
      L2Target tgt;
      if (!resolveL2Target("mail", tgt)) return 1;
      auto& [host, serverPk, hasServerPk] = tgt;

      if (hasServerPk) mc.setServerPubkey(serverPk);
      uint8_t rc = mc.connect(host, rpcPort_arg, actorKey);
      if (rc != CES_OK) {
        printConnectFailed("mail", rc);
        return 1;
      }

      if (cmd_msend->parsed()) {
        uint8_t src = mc.send(mail_to_arg, mail_subject_arg, mail_body_data,
                              mail_attach_arg.empty() ? mail_attach_arg
                                                      : remotePath(mail_attach_arg));
        if (src != CES_OK) {
          std::cerr << "SEND Failed: " << errorString(src) << "\n";
          return 1;
        }
        if (g_quiet) {
          std::cout << "{\"sent\":true}\n";
          return 0;
        }
        print_header("Mail Sent");
        print_field("To",      mail_to_arg);
        print_field("Subject", mail_subject_arg);
        print_field("Bytes",   mail_body_data.size());
        if (!mail_attach_arg.empty()) print_field("Attach", mail_attach_arg);
        std::cout << std::endl;
        return 0;
      }

      std::cerr << "Unknown mail subcommand.\n";
      return 1;
    };

    // ---- handleThink handler ----
    auto handleThink = [&]() -> int {
      L2Target tgt;
      if (!resolveL2Target("think", tgt)) return 1;
      auto& [host, serverPk, hasServerPk] = tgt;

      std::string prompt;
      for (size_t i = 0; i < think_words.size(); ++i) {
        if (i) prompt.push_back(' ');
        prompt += think_words[i];
      }
      if (!think_in_data.empty()) {
        if (!prompt.empty()) prompt.push_back('\n');
        prompt.append(think_in_data.begin(), think_in_data.end());
      }
      if (prompt.empty()) {
        // No words and no --in: the prompt comes from stdin. A terminal
        // would wait silently for Ctrl-D, so say how to give a prompt.
        if (ces::platform::isStdinTty()) {
          std::cerr << "Error: no prompt. Give it as words (cesh think hello"
                       " there), with --in, or pipe it on stdin.\n";
          return 1;
        }
        ces::platform::setStdinBinary();
        prompt.assign(std::istreambuf_iterator<char>(std::cin),
                      std::istreambuf_iterator<char>());
      }
      if (prompt.empty()) {
        std::cerr << "Error: empty prompt\n";
        return 1;
      }
      if (think_chat_arg) {
        // Check the request here too, so that a mistake gets its reason.
        std::string clean, why;
        if (!think_file_arg.empty()) {
          std::cerr << "Error: --chat takes no --file\n";
          return 1;
        }
        if (!thinkChatCheck(prompt, clean, &why)) {
          std::cerr << "Error: not a chat request: " << why << "\n";
          return 1;
        }
      }

      if (hasServerPk) tc.setServerPubkey(serverPk);
      uint8_t rc = tc.connect(host, rpcPort_arg, actorKey);
      if (rc != CES_OK) {
        printConnectFailed("think", rc);
        return 1;
      }

      // "" stays "": no conversation file.
      if (!think_file_arg.empty()) think_file_arg = remotePath(think_file_arg);
      std::string reply;
      uint64_t charged = 0;
      bool endsInNewline = true;
      uint8_t appendError = CES_OK;
      ThinkReport report;
      ThinkChatEnd end;
      if (think_chat_arg) {
        // stdout gets one JSON object, after the whole answer.
        rc = tc.chat(prompt, nullptr, reply, end, charged,
                     think_verbose_arg ? &report : nullptr);
        if (rc == CES_OK) std::cout << thinkChatReplyJson(reply, end) << "\n";
      } else {
        rc = tc.think(prompt,
                      [&](std::string_view piece) {
                        std::cout << piece << std::flush;
                        endsInNewline = piece.back() == '\n';
                      },
                      reply, charged, think_file_arg, &appendError, &report);
        if (!endsInNewline) std::cout << "\n";
      }
      std::cout << std::flush;
      if (rc != CES_OK) {
        std::cerr << (think_chat_arg ? "CHAT" : "THINK") << " Failed: "
                  << errorString(rc) << "\n";
        if (rc == CES_ERROR_ORIGIN_NOT_FOUND ||
            rc == CES_ERROR_INSUFFICIENT_BALANCE)
          std::cerr << "the signer " << actorKey.getPublicKeyHexStr()
                    << " has no account or too little balance on this"
                       " server; fund it (cesh transfer <that key> <amount>"
                       " --open, from a funded key)\n";
        return 1;
      }
      // Only the reply goes to stdout. stderr gets the charge with -v, and
      // a file that was not updated always (the caller asked for it).
      if (think_verbose_arg && !g_quiet) {
        std::cerr << "charged " << charged;   // raw credit units
        if (!think_file_arg.empty() && appendError == CES_OK)
          std::cerr << ", file appended";
        std::cerr << "\n";
        // What the call used and the limits of the server, when the server
        // sends them (an older one does not).
        if (report.usageKnown)
          std::cerr << "tokens prompt " << report.usage.promptTokens << " cached "
                    << report.usage.cachedTokens << " output "
                    << report.usage.outputTokens << "\n";
        if (report.maxInputBytes)
          std::cerr << "limits context " << report.contextTokens << " tokens, input "
                    << report.maxInputBytes << " bytes, output "
                    << report.maxOutTokens << " tokens\n";
      }
      // A reply that reached the longest reply of the server can end in the
      // middle, or be empty when the model used its tokens to reason. (The JSON
      // of a chat request has finish_reason.)
      if (!think_chat_arg && report.usageKnown && report.maxOutTokens > 0 &&
          report.usage.outputTokens >= report.maxOutTokens)
        std::cerr << "the reply is cut: it reached the longest reply of this server ("
                  << report.maxOutTokens << " tokens)\n";
      if (!think_file_arg.empty() && appendError != CES_OK) {
        std::cerr << "file not updated: " << errorString(appendError) << "\n";
        if (appendError == CES_ERROR_INSUFFICIENT_BALANCE)
          std::cerr << "the file's balance cannot pay the append; fund it with "
                       "cesh file deposit " << think_file_arg << " <amount>\n";
      }
      return dataWritten() ? 0 : 1;
    };

    // ---- handleAutoexec handler ----
    auto handleAutoexec = [&]() -> int {
    if (cmd_axi->parsed()) {
      auto programId = parseAssetKey(autoexec_program_arg);
      ces::Bytes input;
      if (!autoexec_input_arg.empty())
        input = ces::parseHex(autoexec_input_arg);

      const uint64_t allowance = cmd_axi->count("--allowance") > 0
        ? autoexec_allowance_arg
        : defaultAssetAllowance(cc, programId, actorKey);
      HashPrefix myPrefix = Account::getMapKey(actorKey.getPublicKeyAsHash());
      auto autoKey = buildAutoexecKey(myPrefix);
      auto autoContent = buildAutoexecContent(
        programId, autoexec_budget_arg, input, actorKey, cc.getServerId(),
        allowance);
      if (!autoContent) {
        std::cerr << "Install Failed: input too large for autoexec asset "
                     "(max ~40 bytes of --input)\n";
        return 1;
      }

      uint8_t rc = cc.createAsset(autoKey, *autoContent, autoexec_days_arg);
      if (rc == CES_OK) {
        std::string keyHex = minx::hashToString(autoKey);
        print_header("Autoexec Installed");
        print_field("Program", autoexec_program_arg);
        print_field("Budget", autoexec_budget_arg);
        print_field("Autoexec Key", keyHex);
        std::cout << "\nTo disable: cesh asset update " << keyHex
                  << " --hexcontent 00\n";
        std::cout << "Success.\n";
      } else {
        std::cerr << "Install Failed: " << errorString(rc) << "\n";
        printPlaceUnknown(rc, autoKey);
        return 1;
      }
    }
      return 0;
    };


    // ---- squery ----

    if (cmd_squery->parsed()) {
      minx::Hash t;
      minx::stringToHash(t, resolveAccountArg(wallet, cc, squery_account_arg));
      std::vector<AccountEntry> vec;
      uint8_t rc = cc.queryAccountSigned(Account::getMapKey(t), 0, vec);
      if (rc == CES_OK && !vec.empty()) {
        if (g_quiet) {
          const auto& a = vec[0];
          std::cout << accountJson(minx::hashToString(a.key), a.balance, a.nonce,
                                   a.lastXferDest, a.lastXferAmount, a.lastXferTime) << "\n";
          return 0;
        }
        print_header("Account (Signed)");
        print_field("Key", minx::hashToString(vec[0].key));
        print_field("Balance", std::to_string(vec[0].balance));
        print_field("Nonce", vec[0].nonce);
        print_field("LastXferDest", hashPrefixToString(vec[0].lastXferDest));
        print_field("LastXferAmount", vec[0].lastXferAmount);
        print_field("LastXferTime", vec[0].lastXferTime);
        std::cout << std::endl;
      } else {
        std::cerr << "Query Failed: " << errorString(rc) << "\n";
        return 1;
      }
    }

    // ---- transfer ----

    else if (cmd_transfer->parsed()) {
      const std::string destHex =
        resolveAccountArg(wallet, cc, transfer_dest_arg, NameQuery::Signed);
      minx::Hash dest;
      minx::stringToHash(dest, destHex);
      int64_t nb;
      uint8_t rc;
      if (transfer_open)
        rc = cc.openTransfer(dest, transfer_amount_arg, nb);
      else
        rc = cc.transfer(dest, transfer_amount_arg, nb);
      if (rc == CES_OK) {
        print_header("Transfer Sent");
        print_field("To", transfer_dest_arg);
        if (destHex != transfer_dest_arg) print_field("Key", destHex);
        print_field("Amount", transfer_amount_arg);
        print_field("Rem. Bal", nb);
        std::cout << "Success.\n";
      } else {
        std::cerr << "Transfer Failed: " << errorString(rc) << "\n";
        printOutcomeUnknown(rc, actorKey.getPublicKeyHexStr());
        if (rc == CES_ERROR_TARGET_NOT_FOUND && !transfer_open)
          std::cerr << "Hint: the destination key has no account on this server. Add --open "
                       "to make it (the transfer then also pays the account fee).\n";
        return 1;
      }
    }

    else if (cmd_payment->parsed()) {
      minx::Hash dest;
      minx::stringToHash(dest, wallet.resolveKey(payment_dest_arg));
      int64_t nb;
      uint8_t rc = cc.createPayment(dest, payment_amount_arg,
                                     static_cast<uint8_t>(payment_days_arg), nb);
      if (rc == CES_OK) {
        print_header("Bill Opened");
        print_field("Key", payment_dest_arg);
        print_field("Amount", payment_amount_arg);
        print_field("Days", (uint64_t)payment_days_arg);
        print_field("Rem. Bal", nb);
        if (!g_quiet)
          std::cout << "No credits moved. To pay this bill: cesh transfer "
                    << minx::hashToString(dest) << " " << payment_amount_arg << "\n";
        std::cout << "Success.\n";
      } else {
        std::cerr << "Payment Failed: " << errorString(rc) << "\n";
        printOutcomeUnknown(rc, actorKey.getPublicKeyHexStr());
        return 1;
      }
    }

    else if (cmd_cross->parsed()) {
      minx::Hash dest;
      minx::stringToHash(dest, wallet.resolveKey(cross_dest_arg));
      int64_t nb;
      uint8_t rc = cc.crossTransfer(dest, cross_amount_arg,
                                     cross_server_arg, nb);
      if (rc == CES_OK) {
        print_header("Cross-Transfer Sent");
        print_field("To", cross_dest_arg);
        print_field("Amount", cross_amount_arg);
        print_field("Server", cross_server_arg);
        print_field("Rem. Bal", nb);
        std::cout << "Success.\n";
      } else {
        std::cerr << "Cross-Transfer Failed: " << errorString(rc) << "\n";
        printOutcomeUnknown(rc, actorKey.getPublicKeyHexStr());
        if (rc == CES_ERROR_UNKNOWN_PEER) {
          if (sameEndpoint(cross_server_arg, server_arg))
            std::cerr << cross_server_arg << " is the server that this command"
                         " uses; a cross goes to another server, and"
                         " cesh transfer pays a key on this one\n";
          else
            std::cerr << "this server has no peer at " << cross_server_arg
                      << " that answers now. A peer can be down for some minutes: try"
                         " later. Or write its address as this server has it: cesh"
                         " peer-info 0 " << server_arg << " shows its first peer, and 1"
                         " the next one\n";
        }
        if (rc == CES_ERROR_QUEUE_FULL)
          std::cerr << "this server cannot send that much to "
                    << cross_server_arg << " now, and took none of it: send"
                       " less, or try later\n";
        return 1;
      }
    }

    else if (cmd_kn_register->parsed()) {
      if (keyname_name_arg.empty() || keyname_name_arg.size() > 32) {
        std::cerr << "Keyname register failed: name must be 1..32 bytes\n";
        return 1;
      }
      ces::Bytes name(keyname_name_arg.begin(), keyname_name_arg.end());
      uint8_t rc = cc.registerKeyName(name);
      if (rc == CES_OK) {
        print_header("Keyname Registered");
        print_field("Name", keyname_name_arg);
        print_field("Key", actorKey.getPublicKeyHexStr());
        std::cout << "Success.\n";
      } else {
        std::cerr << "Keyname register failed: " << errorString(rc) << "\n";
        return 1;
      }
    }

    else if (cmd_kn_clear->parsed()) {
      uint8_t rc = cc.clearKeyName();
      if (rc == CES_OK) {
        print_header("Keyname Cleared");
        print_field("Key", actorKey.getPublicKeyHexStr());
        std::cout << "Success.\n";
      } else {
        std::cerr << "Keyname clear failed: " << errorString(rc) << "\n";
        return 1;
      }
    }

    else if (cmd_kn_sresolve->parsed()) {
      ces::Bytes name(keyname_name_arg.begin(), keyname_name_arg.end());
      minx::Hash key{};
      bool found = false;
      uint8_t rc = cc.queryKeyNameByNameSigned(name, key, found);
      if (rc != CES_OK) {
        std::cerr << "Keyname sresolve failed: " << errorString(rc) << "\n";
        return 1;
      }
      printResolved(found, key);
      return found ? 0 : 1;
    }

    else if (cmd_gossip->parsed()) {
      minx::Hash dest{};  // all-zero = broadcast
      if (!gossip_dest_arg.empty())
        minx::stringToHash(dest, wallet.resolveKey(gossip_dest_arg));
      ces::Bytes msgBytes(gossip_msg_arg.begin(), gossip_msg_arg.end());
      uint8_t rc = cc.gossip(msgBytes, gossip_budget_arg, dest);
      if (rc == CES_OK) {
        if (g_quiet) {
          std::cout << "{\"ok\":true}\n";
        } else {
          print_header("Gossip Sent");
          print_field("Bytes", (uint64_t)msgBytes.size());
          print_field("Budget", gossip_budget_arg);
          print_field("Dest", gossip_dest_arg.empty() ? "broadcast"
                                                       : gossip_dest_arg);
          std::cout << "Success.\n";
        }
      } else {
        std::cerr << "Gossip Failed: " << errorString(rc) << "\n";
        return 1;
      }
    }

    // ---- server-info ----

    else if (cmd_sinfo->parsed()) {
      std::vector<ServerInfoEntry> entries;
      uint8_t rc = cc.queryServerInfo(entries);
      if (rc == CES_OK) {
        print_kv_info("Server Info", entries);
      } else {
        std::cerr << "Server Info Failed: " << errorString(rc) << "\n";
        return 1;
      }
    }

    // ---- builtin-info ----

    else if (cmd_binfo->parsed()) {
      std::vector<ServerInfoEntry> entries;
      uint8_t rc = cc.queryBuiltinInfo(binfo_name, entries);
      if (rc == CES_OK) {
        print_kv_info("Builtin Info: " + binfo_name, entries);
      } else {
        std::cerr << "Builtin Info Failed: " << errorString(rc) << "\n";
        return 1;
      }
    }

    // ---- mine ----

    else if (cmd_mine->parsed()) {
      // Clamp threads to [1, hardware_concurrency]. 0 fallback if the
      // platform can't report concurrency.
      const unsigned hw = std::max(1u, std::thread::hardware_concurrency());
      uint32_t n = mine_threads_arg;
      if (n < 1) n = 1;
      if (n > hw) n = hw;
      if (cc.getServerPowEngine() == 0) {
        std::cerr << "Mining unavailable: server has no PoW engine"
                     " (submissions would be dropped)\n";
        return 1;
      }
      if (const unsigned wait = cc.minutesUntilPoW(); wait > 0) {
        std::cerr << "Mining unavailable: " << powDelayText(wait)
                  << " (submissions would be dropped)\n";
        return 1;
      }
      std::cout << "Mining... (threads=" << n << ")\n";
      auto solStatus = [](int r) -> const char* {
        switch (r) {
        case minx::MINX_SOLUTION_UNSPENT: return "unspent";
        case minx::MINX_SOLUTION_SPENT: return "accepted";
        case minx::MINX_SOLUTION_UNTIMELY: return "untimely";
        case minx::MINX_SOLUTION_UNKNOWN: return "pending verification";
        default: return "?";
        }
      };
      auto result = mineOnce(cc, 1, {}, static_cast<int>(n), [&](int r) {
        std::cout << "Status: " << r << " (" << solStatus(r) << ")   \r"
                  << std::flush;
      });
      if (result.success) {
        std::cout << "\nSuccess! Credit: " << result.credit << "\n";
      } else if (result.status == minx::MINX_SOLUTION_UNTIMELY) {
        std::cerr << "\nRejected (Untimely)\n";
        return 1;
      } else if (result.status < 0) {
        std::cerr << "Mining failed to init\n";
        return 1;
      } else if (result.status == minx::MINX_SOLUTION_UNKNOWN) {
        std::cerr << "\nSubmission not verified: the server responded but"
                     " never verified the solution (still pending or"
                     " dropped; the server may have mining disabled)\n";
        return 1;
      } else {
        std::cerr << "\nSubmission failed (interrupted or no response)\n";
        return 1;
      }
    }

    // ---- asset ----

    else if (cmd_asset->parsed()) return handleAsset();

    // ---- file (L1, ramfile) ----

    else if (cmd_file->parsed()) return handleFile();

    // ---- file (L2, disk) ----

    else if (cmd_dfile->parsed()) return ended(handleDiskFile(), cfc);

    // ---- compute (L2 program instances) ----

    else if (cmd_compute->parsed()) return ended(handleCompute(), cc2);

    // ---- mail (L2 outbound email) ----

    else if (cmd_mail->parsed()) return ended(handleMail(), mc);

    // ---- think (L2 text in, text out) ----

    else if (cmd_think->parsed()) return ended(handleThink(), tc);

    // ---- audit (L2 opaque-handle Lua decryption audit) ----

    else if (cmd_audit->parsed()) return ended(handleAudit(), ac);

    // ---- autoexec ----

    else if (cmd_autoexec->parsed()) return handleAutoexec();

  } catch (std::exception& e) {
    std::cerr << "Error: " << e.what() << "\n";
    return 1;
  }

  return 0;
}
