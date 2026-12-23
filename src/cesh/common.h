// Helpers that the command line (main.cpp) and `cesh rpc` share: the JSON
// objects of `-q`, the names of the service states and policies, and the forms
// of an account and of a remote path.

#pragma once

#include <ces/client.h>
#include <ces/l2/compute_client.h>
#include <ces/l2/file_client.h>
#include <ces/util/wallet.h>

#include <array>
#include <cstdint>
#include <string>
#include <vector>

// The text as the inside of a JSON string.
std::string jesc(const std::string& s);

std::string pingJson(const ces::CesClient& cc);
// Why a search for a solution has no use now. `minutes` is what
// CesClient::minutesUntilPoW gives, and not 0.
std::string powDelayText(unsigned minutes);
std::string accountJson(const std::string& keyHex, int64_t balance, uint32_t nonce,
                        const ces::HashPrefix& lastXferDest, uint64_t lastXferAmount,
                        uint32_t lastXferTime);
std::string assetJson(const std::string& queryId, const ces::HashPrefix& owner,
                      uint16_t balance, uint32_t price, const ces::AssetData& content);
std::string kvInfoJson(const std::vector<ces::ServerInfoEntry>& entries);
std::string keyNameJson(const std::string& name, bool found, const minx::Hash& key);
std::string fileStatJson(const std::string& remote, const ces::CesFileClient::StatInfo& info);
// `withBalance` is false for an entry of INSTANCES: that verb gives no balance,
// and a 0 would say that the program has no credits.
std::string instanceJson(const ces::CesComputeClient::InstanceInfo& e, bool withBalance = true);
std::string serviceResolveJson(const ces::CesComputeClient::ServiceResolveInfo& r);
std::string serviceInfoJson(const ces::CesComputeClient::ServiceInfo& s);
std::string serviceCreateJson(const ces::CesComputeClient::ServiceCreateResult& r);

const char* serviceStateName(uint8_t st);
const char* wakePolicyName(uint8_t wp);
const char* serviceTierName(uint8_t tier);
bool parseWakePolicy(const std::string& s, uint8_t& out);
bool parseServiceTier(const std::string& s, uint8_t& out);

// Decimal digits only.
bool parseNumericPid(const std::string& s, uint64_t& outPid);
bool parseHex32(const std::string& hex, std::array<uint8_t, 32>& out);
bool isNonZeroSha(const std::array<uint8_t, 32>& a);

// How to ask the server for the key of a name. Somebody on the network path can
// change the free answer, so a payment asks for the signed one, which costs a
// query fee.
enum class NameQuery { Free, Signed };

// A destination or account argument as a 64-hex public key: a key, @N, or a
// key name that this server knows (names are first-class on CES: one name,
// one key). Throws with a message a person can act on.
std::string resolveAccountArg(const ces::Wallet& wallet, ces::CesClient& cc,
                              const std::string& arg,
                              NameQuery how = NameQuery::Free);

// A remote path for the L2 verbs: a bare name is /h/<signer>/<name>, and
// /h/@N/... is the home of wallet key @N.
std::string remoteFilePath(const ces::Wallet& wallet, const std::string& signerHex,
                           const std::string& raw);
