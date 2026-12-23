#include "rpcserver.h"

#include "appmodel.h"

#include <ces/util/resolver.h>
#include <ces/util/wallet.h>

#include <QMessageBox>
#include <QJsonArray>
#include <QPointer>
#include <QPushButton>
#include <QRegularExpression>

#include <cmath>
#include <cstring>
#include <stdexcept>

#include "console.h"

RpcServer::RpcServer(RpcWalletBridge bridge, ConsoleWidget* console,
                     bool autoApprove, QObject* parent)
  : QObject(parent), bridge_(std::move(bridge)), console_(console),
    autoApprove_(autoApprove) {
  pool_.setMaxThreadCount(1);
}

bool RpcServer::endRequests(int ms) {
  pool_.clear();
  return pool_.waitForDone(ms);
}

bool RpcServer::start(uint16_t port) {
  server_ = new QTcpServer(this);
  connect(server_, &QTcpServer::newConnection,
    this, &RpcServer::onNewConnection);

  if (!server_->listen(QHostAddress::LocalHost, port)) {
    log("RPC: failed to listen on port " + QString::number(port));
    return false;
  }
  log("RPC: listening on localhost:" + QString::number(port));
  return true;
}

void RpcServer::stop() {
  if (server_) {
    server_->close();
    server_->deleteLater();
    server_ = nullptr;
  }
}

void RpcServer::onNewConnection() {
  while (auto* socket = server_->nextPendingConnection()) {
    // Queued: the question of a new site runs an event loop, and there the socket
    // can be deleted. That must not happen inside a signal of the socket.
    connect(socket, &QTcpSocket::readyRead, this, &RpcServer::onReadyRead,
            Qt::QueuedConnection);
    connect(socket, &QTcpSocket::disconnected, this, &RpcServer::onDisconnected);
  }
}

void RpcServer::onReadyRead() {
  // The question of resolveOrigin runs an event loop. The page can go away
  // there, and then onDisconnected deletes the socket. QPointer becomes null.
  QPointer<QTcpSocket> socket = qobject_cast<QTcpSocket*>(sender());
  if (!socket) return;

  QByteArray data = socket->property("_buf").toByteArray();
  data += socket->readAll();
  // Bound the buffered request so a large/absent Content-Length can't grow it
  // without limit (localhost, but still).
  if (data.size() > 4 * 1024 * 1024) {
    socket->close();
    return;
  }
  socket->setProperty("_buf", data);

  int headerEnd = data.indexOf("\r\n\r\n");
  if (headerEnd < 0) return;

  int contentLength = 0;
  int clPos = data.indexOf("Content-Length:");
  if (clPos < 0) clPos = data.indexOf("content-length:");
  if (clPos >= 0) {
    int clEnd = data.indexOf("\r\n", clPos);
    contentLength = data.mid(clPos + 15, clEnd - clPos - 15).trimmed().toInt();
  }

  int bodyStart = headerEnd + 4;
  if (data.size() - bodyStart < contentLength) return;

  auto req = parseHttp(data);
  socket->setProperty("_buf", QByteArray());

  if (!req.valid) {
    sendResponse(socket, 400, R"({"error":"Bad request"})");
    return;
  }

  if (req.method == "OPTIONS") {
    sendCorsHeaders(socket, req.origin);
    return;
  }

  if (req.method != "POST") {
    sendResponse(socket, 405, R"({"error":"Method not allowed"})", req.origin);
    return;
  }

  QJsonParseError err;
  auto doc = QJsonDocument::fromJson(req.body, &err);
  if (doc.isNull() || !doc.isObject()) {
    sendResponse(socket, 400,
      R"({"jsonrpc":"2.0","error":{"code":-32700,"message":"Parse error"},"id":null})",
      req.origin);
    return;
  }

  auto rpcReq = doc.object();
  auto id = rpcReq.value("id");

  int keyIndex = resolveOrigin(req.origin);
  if (!socket) return;  // nobody waits for the reply any more
  if (keyIndex < 0) {
    QJsonObject errResp;
    errResp["jsonrpc"] = "2.0";
    errResp["error"] = QJsonObject{
      {"code", -32000}, {"message", "Origin denied by user"}};
    errResp["id"] = id;
    sendResponse(socket, 403,
      QJsonDocument(errResp).toJson(QJsonDocument::Compact), req.origin);
    return;
  }

  const Site site{keyIndex, bridge_.keyPair(keyIndex),
                  QString::fromStdString(bridge_.label(keyIndex)),
                  bridge_.currentServer()};
  pool_.start([this, rpcReq, site, id, origin = req.origin, socket] {
    auto result = dispatch(rpcReq, site);
    result["id"] = id;
    result["jsonrpc"] = "2.0";
    const QByteArray body = QJsonDocument(result).toJson(QJsonDocument::Compact);
    QMetaObject::invokeMethod(this, [this, socket, body, origin] {
      if (socket) sendResponse(socket, 200, body, origin);  // else the page is gone
    }, Qt::QueuedConnection);
  });
}

void RpcServer::onDisconnected() {
  auto* socket = qobject_cast<QTcpSocket*>(sender());
  if (socket) socket->deleteLater();
}

RpcServer::HttpRequest RpcServer::parseHttp(const QByteArray& raw) {
  HttpRequest req;
  int firstLine = raw.indexOf("\r\n");
  if (firstLine < 0) return req;

  QString requestLine = QString::fromUtf8(raw.left(firstLine));
  auto parts = requestLine.split(' ');
  if (parts.size() < 2) return req;
  req.method = parts[0];

  int originPos = raw.indexOf("\r\nOrigin:");
  if (originPos < 0) originPos = raw.indexOf("\r\norigin:");
  if (originPos >= 0) {
    int originEnd = raw.indexOf("\r\n", originPos + 2);
    req.origin = QString::fromUtf8(
      raw.mid(originPos + 9, originEnd - originPos - 9)).trimmed();
  }

  int bodyStart = raw.indexOf("\r\n\r\n") + 4;
  if (bodyStart < raw.size())
    req.body = raw.mid(bodyStart);

  req.valid = true;
  return req;
}

void RpcServer::sendResponse(QTcpSocket* socket, int status,
                             const QByteArray& body, const QString& origin) {
  QByteArray resp = "HTTP/1.1 " + QByteArray::number(status) + " OK\r\n"
    "Content-Type: application/json\r\n"
    "Content-Length: " + QByteArray::number(body.size()) + "\r\n";
  if (!origin.isEmpty()) {
    resp += "Access-Control-Allow-Origin: " + origin.toUtf8() + "\r\n";
    resp += "Access-Control-Allow-Methods: POST, OPTIONS\r\n";
    resp += "Access-Control-Allow-Headers: Content-Type\r\n";
  }
  resp += "\r\n";
  resp += body;
  socket->write(resp);
  socket->flush();
  socket->disconnectFromHost();
}

void RpcServer::sendCorsHeaders(QTcpSocket* socket, const QString& origin) {
  QByteArray resp = "HTTP/1.1 204 No Content\r\n"
    "Access-Control-Allow-Origin: " + origin.toUtf8() + "\r\n"
    "Access-Control-Allow-Methods: POST, OPTIONS\r\n"
    "Access-Control-Allow-Headers: Content-Type\r\n"
    "Access-Control-Max-Age: 86400\r\n"
    "\r\n";
  socket->write(resp);
  socket->flush();
  socket->disconnectFromHost();
}

// The content of an asset from the text of a page. A text that does not fit is
// an error: the page must not get "ok" for a part of its data.
static ces::AssetData contentFromText(const QString& text) {
  const QByteArray utf8 = text.toUtf8();
  ces::AssetData ad{};
  if (static_cast<size_t>(utf8.size()) > ad.size())
    throw std::runtime_error("'content' has " + std::to_string(utf8.size()) +
                             " bytes, and an asset has room for " +
                             std::to_string(ad.size()));
  std::memcpy(ad.data(), utf8.data(), static_cast<size_t>(utf8.size()));
  return ad;
}

// A whole number from 0 to `max` in the parameters of a page. `out` keeps its value when
// the name is absent. False for all else, such as a text or a fraction: toInt() gives
// its default for these, and the page would get "ok" for a number that it did not send.
static bool readWhole(const QJsonObject& params, const QString& name, qint64 max,
                      qint64& out) {
  const QJsonValue v = params.value(name);
  if (v.isUndefined() || v.isNull()) return true;
  const qint64 n = v.toInteger(-1);
  if (n < 0 || n > max) return false;
  out = n;
  return true;
}

static bool isOriginLabel(const std::string& label) {
  return label == "null" || label.find("://") != std::string::npos;
}

// The units of an amount that a page gives in credits. 0.29 credits are
// 28999999.999999996 units in a double, so take the nearest unit.
static uint64_t toUnits(double credits) {
  return static_cast<uint64_t>(
    std::llround(credits * static_cast<double>(ces::PRICE_UNIT)));
}

// A browser sends an origin as scheme://host or scheme://host:port. Each other
// text comes from a program that is not a browser.
static bool isBrowserOrigin(const QString& origin) {
  static const QRegularExpression form(QRegularExpression::anchoredPattern(
    QStringLiteral("[a-z][a-z0-9+.-]*://[^\\s/<>\"']+")));
  return form.match(origin).hasMatch();
}

int RpcServer::resolveOrigin(const QString& origin) {
  // The person can give any label to a key. Only a label that is an origin
  // belongs to a site.
  if (!isBrowserOrigin(origin)) {
    log("RPC: refused a request that names no web site");
    return -1;
  }

  std::string label = origin.toStdString();
  int idx = bridge_.findByLabel(label);
  if (idx >= 0)
    return idx;

  if (!autoApprove_) {
    if (blocked_.contains(origin)) return -1;
    QMessageBox box(QMessageBox::Question, "Wallet Access Request",
      QString("%1\n\nwants wallet access.\nA new account will be created for "
              "this app. The app can spend all that is in this account.\n"
              "To start, the account gets 1 credit from one of your accounts, "
              "if one of them has 2 credits or more.\n\n"
              "Allow?")
        .arg(origin),
      QMessageBox::Yes | QMessageBox::No);
    box.setTextFormat(Qt::PlainText);
    box.setDefaultButton(QMessageBox::No);
    // Esc and the close button of the window are a plain No.
    box.setEscapeButton(QMessageBox::No);
    auto* never = box.addButton("No, and do not ask again",
                                QMessageBox::RejectRole);
    box.exec();

    if (box.clickedButton() == never) blocked_.insert(origin);
    if (box.standardButton(box.clickedButton()) != QMessageBox::Yes) {
      log("RPC: denied origin " + origin);
      return -1;
    }
    // Another request of the same site can have its key by now. It ran while
    // this question was open.
    idx = bridge_.findByLabel(label);
    if (idx >= 0) return idx;
  } else {
    log("RPC: auto-approved origin " + origin);
  }

  idx = bridge_.generateKey(label);
  if (!bridge_.saveAndRefresh()) {
    // The key is only in memory, and is gone at the end of the program. The
    // site must not use it, and no credit must go to it.
    idx = bridge_.findByLabel(label);
    if (idx >= 0) bridge_.removeKey(idx);
    log("RPC: the wallet was not saved, so there is no account for " + origin);
    return -1;
  }
  log("RPC: approved origin " + origin + " → @" + QString::number(idx));
  tryAutoFund(idx);
  return idx;
}

QJsonObject RpcServer::dispatch(const QJsonObject& request, const Site& site) {
  QString method = request.value("method").toString();
  auto params = request.value("params").toObject();

  if (method == "ping") {
    return QJsonObject{{"result", "pong"}};
  }

  if (method == "getAccount") {
    return QJsonObject{{"result", QJsonObject{
      {"publicKey", QString::fromStdString(site.key.getPublicKeyHexStr())},
      {"index", site.keyIndex},
      {"label", site.label}
    }}};
  }

  // --- Unsigned: queryAsset (free, no key needed) ---
  if (method == "queryAsset") {
    QString assetKey = params.value("key").toString();
    if (assetKey.isEmpty())
      return errorResult(-32602, "Missing 'key' parameter");

    const QString& server = site.server;
    if (server.isEmpty())
      return errorResult(-32000, "No current server configured");

    try {
      auto probe = ces::Resolver::probe(server.toStdString());
      auto clientPtr = probe.makeClient(false);
      auto& client = *clientPtr;
      client.start(0);
      if (!probe.connect(client)) {
        client.stop();
        return errorResult(-32000, "Connect failed");
      }

      minx::Hash aid = parseAssetKey(assetKey);

      ces::HashPrefix owner{};
      ces::AssetData content{};
      uint16_t balance = 0;
      uint32_t price = 0;
      const uint8_t rc = client.queryAsset(aid, owner, content, balance, price);
      client.disconnect();
      client.stop();
      if (rc != ces::CES_OK)
        return errorResult(-32000, ces::errorString(rc));

      // The text that was stored, or all 210 bytes as hex when they are no text
      const QByteArray raw(reinterpret_cast<const char*>(content.data()),
                           static_cast<qsizetype>(content.size()));
      QString contentStr = assetText(raw, /*lines=*/true);
      if (contentStr.isEmpty()) contentStr = raw.toHex();
      QString ownerHex;
      for (auto b : owner) ownerHex += QString("%1").arg(b, 2, 16, QChar('0'));

      return QJsonObject{{"result", QJsonObject{
        {"owner", ownerHex},
        {"content", contentStr},
        {"days", ces::assetDays(balance)},
        {"ownerPays", ces::isAssetOwnerPays(balance)},
        {"private", ces::isAssetPrivate(balance)},
        {"assetOwned", ces::isAssetOwned(balance)},
        {"immutable", ces::isAssetImmutable(balance)},
        {"price", static_cast<int>(price)}
      }}};
    } catch (std::exception& e) {
      return errorResult(-32000, e.what());
    }
  }

  // --- Signed operations (require approved origin + key) ---

  if (method == "createAsset") {
    QString assetKey = params.value("key").toString();
    QString content = params.value("content").toString();
    qint64 days = 30;
    if (assetKey.isEmpty() || content.isEmpty())
      return errorResult(-32602, "Missing 'key' or 'content' parameter");
    if (!readWhole(params, "days", UINT16_MAX, days))
      return errorResult(-32602, "'days' must be a whole number");

    return executeOnServer(site, [&](ces::CesClient& client) {
      minx::Hash aid = parseAssetKey(assetKey);
      ces::AssetData ad = contentFromText(content);

      uint8_t rc = client.createAsset(aid, ad, static_cast<uint16_t>(days));
      if (rc == ces::CES_OK)
        return QJsonObject{{"result", "ok"}};
      return errorResult(-32000, ces::errorString(rc));
    });
  }

  if (method == "fundAsset") {
    QString assetKey = params.value("key").toString();
    qint64 days = 1;
    if (assetKey.isEmpty())
      return errorResult(-32602, "Missing 'key' parameter");
    if (!readWhole(params, "days", UINT16_MAX, days))
      return errorResult(-32602, "'days' must be a whole number");

    return executeOnServer(site, [&](ces::CesClient& client) {
      minx::Hash aid = parseAssetKey(assetKey);

      uint8_t rc = client.fundAsset(aid, static_cast<uint16_t>(days));
      if (rc == ces::CES_OK)
        return QJsonObject{{"result", "ok"}};
      return errorResult(-32000, ces::errorString(rc));
    });
  }

  if (method == "transfer") {
    QString dest = params.value("dest").toString();
    double amount = params.value("amount").toDouble(0);
    bool open = params.value("open").toBool(false);
    if (dest.isEmpty() || amount <= 0)
      return errorResult(-32602, "Missing 'dest' or 'amount' parameter");

    uint64_t intAmount = toUnits(amount);

    return executeOnServer(site, [&](ces::CesClient& client) {
      minx::Hash destKey;
      if (dest.size() == 64)
        minx::stringToHash(destKey, dest.toStdString());
      else {
        // Try wallet resolution (@N)
        std::string resolved = dest.toStdString();
        destKey.fill(0);
        minx::stringToHash(destKey, resolved);
      }

      int64_t newBal = 0;
      uint8_t rc;
      if (open)
        rc = client.openTransfer(destKey, intAmount, newBal);
      else
        rc = client.transfer(destKey, intAmount, newBal);

      if (rc == ces::CES_OK)
        return QJsonObject{{"result", QJsonObject{
          {"newBalance", QString::number(newBal)},
          {"amount", QString::number(intAmount)}
        }}};
      return errorResult(-32000, ces::errorString(rc));
    });
  }

  if (method == "updateAsset") {
    QString assetKey = params.value("key").toString();
    QString content = params.value("content").toString();
    qint64 price = 0;
    if (assetKey.isEmpty() || content.isEmpty())
      return errorResult(-32602, "Missing 'key' or 'content' parameter");
    if (!readWhole(params, "price", UINT32_MAX, price))
      return errorResult(-32602, "'price' must be a whole number of credits");

    return executeOnServer(site, [&](ces::CesClient& client) {
      minx::Hash aid = parseAssetKey(assetKey);
      ces::AssetData ad = contentFromText(content);
      ces::HashPrefix owner = ces::Account::getMapKey(site.key.getPublicKeyAsHash());
      uint8_t rc = client.updateAsset(aid, owner, ad, static_cast<uint32_t>(price));
      if (rc == ces::CES_OK) return QJsonObject{{"result", "ok"}};
      return errorResult(-32000, ces::errorString(rc));
    });
  }

  if (method == "updateAssetFast") {
    QString assetKey = params.value("key").toString();
    QString content = params.value("content").toString();
    if (assetKey.isEmpty() || content.isEmpty())
      return errorResult(-32602, "Missing 'key' or 'content' parameter");

    return executeOnServer(site, [&](ces::CesClient& client) {
      minx::Hash aid = parseAssetKey(assetKey);
      ces::AssetData ad = contentFromText(content);
      uint8_t rc = client.updateAssetFast(aid, ad);
      if (rc == ces::CES_OK) return QJsonObject{{"result", "ok"}};
      return errorResult(-32000, ces::errorString(rc));
    });
  }

  if (method == "updateAssetMeta") {
    QString assetKey = params.value("key").toString();
    qint64 price = 0;
    if (assetKey.isEmpty())
      return errorResult(-32602, "Missing 'key' parameter");
    if (!readWhole(params, "price", UINT32_MAX, price))
      return errorResult(-32602, "'price' must be a whole number of credits");

    return executeOnServer(site, [&](ces::CesClient& client) {
      minx::Hash aid = parseAssetKey(assetKey);
      ces::HashPrefix owner = ces::Account::getMapKey(site.key.getPublicKeyAsHash());
      uint8_t rc = client.updateAssetMeta(aid, owner, static_cast<uint32_t>(price));
      if (rc == ces::CES_OK) return QJsonObject{{"result", "ok"}};
      return errorResult(-32000, ces::errorString(rc));
    });
  }

  if (method == "buyAsset") {
    QString assetKey = params.value("key").toString();
    double maxPrice = params.value("maxPrice").toDouble(0);
    if (assetKey.isEmpty() || maxPrice <= 0)
      return errorResult(-32602, "Missing 'key' or 'maxPrice' parameter");

    uint64_t intPrice = toUnits(maxPrice);

    return executeOnServer(site, [&](ces::CesClient& client) {
      minx::Hash aid = parseAssetKey(assetKey);
      uint8_t rc = client.buyAsset(aid, intPrice);
      if (rc == ces::CES_OK) return QJsonObject{{"result", "ok"}};
      return errorResult(-32000, ces::errorString(rc));
    });
  }

  if (method == "giveAsset") {
    QString assetKey = params.value("key").toString();
    QString newOwner = params.value("newOwner").toString();
    if (assetKey.isEmpty() || newOwner.isEmpty())
      return errorResult(-32602, "Missing 'key' or 'newOwner' parameter");

    return executeOnServer(site, [&](ces::CesClient& client) {
      minx::Hash aid = parseAssetKey(assetKey);
      minx::Hash ownerKey;
      minx::stringToHash(ownerKey, newOwner.toStdString());
      ces::HashPrefix ownerPrefix = ces::Account::getMapKey(ownerKey);
      uint8_t rc = client.giveAsset(aid, ownerPrefix);
      if (rc == ces::CES_OK) return QJsonObject{{"result", "ok"}};
      return errorResult(-32000, ces::errorString(rc));
    });
  }

  if (method == "crossTransfer") {
    QString dest = params.value("dest").toString();
    QString server = params.value("server").toString();
    double amount = params.value("amount").toDouble(0);
    if (dest.isEmpty() || server.isEmpty() || amount <= 0)
      return errorResult(-32602, "Missing 'dest', 'server', or 'amount'");

    uint64_t intAmount = toUnits(amount);

    return executeOnServer(site, [&](ces::CesClient& client) {
      minx::Hash destKey;
      minx::stringToHash(destKey, dest.toStdString());
      int64_t newBal = 0;
      uint8_t rc = client.crossTransfer(destKey, intAmount,
                                         server.toStdString(), newBal);
      if (rc == ces::CES_OK)
        return QJsonObject{{"result", QJsonObject{
          {"newBalance", QString::number(newBal)},
          {"amount", QString::number(intAmount)}
        }}};
      return errorResult(-32000, ces::errorString(rc));
    });
  }

  if (method == "queryBalance") {
    // Query the app's own account balance
    return executeOnServer(site, [&](ces::CesClient& client) {
      ces::HashPrefix myId = ces::Account::getMapKey(
        site.key.getPublicKeyAsHash());
      int64_t balance = 0;
      uint32_t nonce = 0;
      const uint8_t rc = client.queryAccount(myId, balance, nonce);
      if (rc != ces::CES_OK)
        return errorResult(-32000, ces::errorString(rc));
      return QJsonObject{{"result", QJsonObject{
        {"balance", QString::number(balance)},
        {"nonce", static_cast<int>(nonce)}
      }}};
    });
  }

  return errorResult(-32601, "Method not found: " + method.toStdString());
}

minx::Hash RpcServer::parseAssetKey(const QString& key) {
  minx::Hash aid;
  if (key.size() == 64) {
    minx::stringToHash(aid, key.toStdString());
  } else {
    const QByteArray utf8 = key.toUtf8();
    if (static_cast<size_t>(utf8.size()) > aid.size())
      throw std::runtime_error("'key' has " + std::to_string(utf8.size()) +
                               " bytes, and the name of an asset has at most 32");
    aid.fill(0);
    std::memcpy(aid.data(), utf8.data(), static_cast<size_t>(utf8.size()));
  }
  return aid;
}

QJsonObject RpcServer::errorResult(int code, const std::string& msg) {
  return QJsonObject{{"error", QJsonObject{
    {"code", code}, {"message", QString::fromStdString(msg)}}}};
}

QJsonObject RpcServer::executeOnServer(
    const Site& site,
    std::function<QJsonObject(ces::CesClient&)> fn) {
  const QString& server = site.server;
  if (server.isEmpty())
    return errorResult(-32000, "No current server configured");

  try {
    auto probe = ces::Resolver::probe(server.toStdString());
    auto clientPtr = probe.makeClient(false);
    auto& client = *clientPtr;
    client.setKey(site.key);
    client.start(0);
    if (!probe.connect(client)) {
      client.stop();
      return errorResult(-32000, "Connect failed");
    }
    auto result = fn(client);
    client.disconnect();
    client.stop();
    return result;
  } catch (std::exception& e) {
    return errorResult(-32000, e.what());
  }
}

void RpcServer::tryAutoFund(int newKeyIndex) {
  static constexpr int64_t FUND_AMOUNT = static_cast<int64_t>(ces::PRICE_UNIT);       // 1.0 credit
  static constexpr int64_t MIN_SOURCE  = 2 * static_cast<int64_t>(ces::PRICE_UNIT);   // 2.0 credits

  QString server = bridge_.currentServer();
  if (server.isEmpty()) return;

  auto accounts = bridge_.getAccounts();

  int sourceIndex = -1;
  for (auto& a : accounts) {
    if (a.exists && a.balance >= MIN_SOURCE && a.index != newKeyIndex &&
        !isOriginLabel(bridge_.label(a.index))) {
      sourceIndex = a.index;
      break;
    }
  }
  if (sourceIndex < 0) {
    log("RPC: auto-fund skipped (no account with >= 2.0 credits)");
    return;
  }

  const Site source{sourceIndex, bridge_.keyPair(sourceIndex), {}, server};
  const minx::Hash dest = bridge_.keyPair(newKeyIndex).getPublicKeyAsHash();
  // The first request of the site comes to the pool after this.
  pool_.start([this, source, dest, newKeyIndex] {
    const QJsonObject result = executeOnServer(source, [&](ces::CesClient& client) {
      int64_t newBal = 0;
      const uint8_t rc = client.openTransfer(dest, FUND_AMOUNT, newBal);
      return rc == ces::CES_OK ? QJsonObject{{"result", "ok"}}
                               : errorResult(-32000, ces::errorString(rc));
    });
    const QString error = result["error"]["message"].toString();
    const QString text =
        error.isEmpty() ? QString("RPC: auto-funded @%1 with 1.0 credit from @%2")
                            .arg(newKeyIndex).arg(source.keyIndex)
                        : "RPC: auto-fund failed: " + error;
    QMetaObject::invokeMethod(this, [this, text] { log(text); }, Qt::QueuedConnection);
  });
}

void RpcServer::log(const QString& msg) {
  if (console_) console_->appendLog(msg);
}
