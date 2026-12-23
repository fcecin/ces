#include <ces/assets.h>
#include <ces/ramfilestore.h>   // ces::sha256
#include <minx/blog.h>

#include <boost/unordered/unordered_flat_set.hpp>

LOG_MODULE("ast");

namespace ces {

HashPrefix managedOwnerId(const minx::Hash& programKey) {
  return getHashPrefix(sha256(programKey.data(), programKey.size()));
}

Assets::Assets(const std::string& dataDir, uint64_t minAsset,
               uint64_t flushValue, size_t bufferSize)
    : store_(dataDir, logkv::StoreFlags::createDir, bufferSize),
      log_("assets", flushValue) {
  store_.getObjects().reserve(minAsset);
  convertOldOwnerIds();
}

// Older versions named the program of a managed asset by the first 8 bytes of
// its key. Such an asset gets the new id, if only one asset has these bytes.
void Assets::convertOldOwnerIds() {
  boost::unordered_flat_set<HashPrefix> ids;
  for (const auto& [key, asset] : store_.getObjects())
    if (isAssetOwned(asset.getBalance())) ids.insert(asset.getOwnerId());
  if (ids.empty()) return;

  boost::unordered_flat_map<HashPrefix, minx::Hash> programs;   // zero key: two or more
  for (const auto& [key, asset] : store_.getObjects()) {
    const HashPrefix prefix = getHashPrefix(key);
    if (!ids.contains(prefix)) continue;
    if (!programs.emplace(prefix, key).second) programs[prefix] = minx::Hash{};
  }
  if (programs.empty()) return;
  for (const auto& [key, asset] : store_.getObjects())
    programs.erase(managedOwnerId(key));   // a new id

  size_t converted = 0, closed = 0;
  Asset::SerModeGuard guard(Asset::SerMode::Meta);
  for (auto it = store_.begin(); it != store_.end(); ++it) {
    Asset& asset = it->second;
    if (!isAssetOwned(asset.getBalance())) continue;
    const auto program = programs.find(asset.getOwnerId());
    if (program == programs.end()) continue;
    if (program->second == minx::Hash{}) { ++closed; continue; }
    asset = Asset(managedOwnerId(program->second), asset.getContent(),
                  asset.getBalance(), asset.getStoredPrice());
    store_.persist(it);
    ++converted;
  }
  if (converted > 0) {
    LOGINFO << "managed assets got the new id of their program" << VAR(converted);
    log_.write(store_, true);
  }
  if (closed > 0) {
    LOGWARNING << "managed assets stay closed: more than one asset has the "
                  "first 8 bytes of their program" << VAR(closed);
  }
}

Assets::ActiveAsset Assets::get(const minx::Hash& assetId) {
  return ActiveAsset{*this, assetId, store_.find(assetId)};
}

Assets::ActiveAsset Assets::getFirst() {
  auto it = store_.begin();
  if (it != store_.end()) {
    return ActiveAsset{*this, it->first, it};
  }
  return ActiveAsset{*this, minx::Hash{}, it};
}

void Assets::checkFlush(uint64_t amount) {
  log_.changed(amount);
  log_.check(store_);
}

void Assets::flushLog(bool sync) { log_.write(store_, sync); }

bool Assets::ActiveAsset::exists() const { return it != parent.store_.end(); }

Asset& Assets::ActiveAsset::data() { return it->second; }
const Asset& Assets::ActiveAsset::data() const { return it->second; }

HashPrefix Assets::ActiveAsset::getOwnerId() const {
  return exists() ? it->second.getOwnerId() : HashPrefix{};
}
uint32_t Assets::ActiveAsset::getPrice() const {
  return exists() ? it->second.getPrice() : 0;
}
uint16_t Assets::ActiveAsset::getBalance() const {
  return exists() ? it->second.getBalance() : 0;
}
const AssetData& Assets::ActiveAsset::getContent() const {
  static const AssetData kEmpty{};
  return exists() ? it->second.getContent() : kEmpty;
}

void Assets::ActiveAsset::setContent(const AssetData& content) {
  if (!exists())
    return;
  data().setContent(content);
  // RAM only — no WAL persist. Survives via snapshots.
  LOGTRACE << "setContent" << VAR(id);
}

void Assets::ActiveAsset::setPrice(uint32_t price) {
  persistWithMode(Asset::SerMode::Meta,
                  [&](Asset& a) { a.setPrice(price); });
  if (exists()) {
    LOGTRACE << "setPrice" << VAR(id) << VAR(price);
  }
}

void Assets::ActiveAsset::setOwner(const HashPrefix& newOwner) {
  persistWithMode(Asset::SerMode::Meta,
                  [&](Asset& a) { a.setOwnerId(newOwner); });
  if (exists()) {
    LOGTRACE << "setOwner" << VAR(id) << VAR(newOwner);
  }
}

void Assets::ActiveAsset::setBalance(uint16_t newBalance) {
  persistWithMode(Asset::SerMode::Balance,
                  [&](Asset& a) { a.setBalance(newBalance); });
  if (exists()) {
    LOGTRACE << "setBalance" << VAR(id) << VAR(newBalance);
  }
}

void Assets::ActiveAsset::updateFull(const HashPrefix& newOwner,
                                     const AssetData& content, uint32_t price) {
  persistWithMode(Asset::SerMode::Full, [&](Asset& a) {
    a.setForeign(false);
    a.setOwnerId(newOwner);
    a.setContent(content);
    a.setPrice(price);
  });
  LOGTRACE << "updateFull" << VAR(id) << VAR(newOwner) << VAR(price);
}

void Assets::ActiveAsset::transferOwnership(const HashPrefix& newOwner) {
  persistWithMode(Asset::SerMode::Meta, [&](Asset& a) {
    a.setOwnerId(newOwner);
    a.setPrice(0);
  });
  if (exists()) {
    LOGTRACE << "transferOwnership" << VAR(id) << VAR(newOwner);
  }
}

void Assets::ActiveAsset::leaveProgram() {
  if (isAssetOwned(getBalance()))
    persistWithMode(Asset::SerMode::Full, [](Asset& a) { a.leaveProgram(); });
}

} // namespace ces
