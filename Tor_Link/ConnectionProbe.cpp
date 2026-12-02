#include "ConnectionProbe.h"

#include <QHostAddress>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QNetworkRequest>

namespace {
constexpr qsizetype maxProbeBytes = 65536;
constexpr int probeTimeoutMs = 12000;
}

ConnectionProbe::ConnectionProbe(QObject *parent) : QObject(parent)
{
    timeout.setSingleShot(true);
    connect(&timeout, &QTimer::timeout, this, [this] {
        if (reply)
            reply->abort();
    });
}

void ConnectionProbe::start(quint16 port, bool httpTunnel)
{
    cancel();
    network.clearConnectionCache();
    QNetworkProxy proxy(httpTunnel ? QNetworkProxy::HttpProxy : QNetworkProxy::Socks5Proxy,
                        QStringLiteral("127.0.0.1"), port);
    proxy.setCapabilities(proxy.capabilities() | QNetworkProxy::HostNameLookupCapability);
    network.setProxy(proxy);
    request(false);
}

void ConnectionProbe::cancel()
{
    timeout.stop();
    if (reply) {
        reply->disconnect(this);
        reply->abort();
        reply->deleteLater();
        reply = nullptr;
    }
    body.clear();
}

ConnectionProbe::Result ConnectionProbe::parseTorCheck(const QByteArray &body, QString &ip)
{
    ip.clear();
    const auto json = QJsonDocument::fromJson(body).object();
    const auto isTor = json.value("IsTor");
    if (!isTor.isBool())
        return Unavailable;
    if (!isTor.toBool())
        return NotTor;
    const QHostAddress address(json.value("IP").toString());
    if (address.isNull() || !address.scopeId().isEmpty())
        return Unavailable;
    ip = address.toString();
    return Verified;
}

void ConnectionProbe::request(bool fallback)
{
    QNetworkRequest request(QUrl(fallback ? QStringLiteral("https://example.com/")
                                          : QStringLiteral("https://check.torproject.org/api/ip")));
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    request.setAttribute(QNetworkRequest::CacheLoadControlAttribute, QNetworkRequest::AlwaysNetwork);
    reply = network.get(request);
    auto *active = reply;
    active->setReadBufferSize(maxProbeBytes + 1);
    connect(active, &QNetworkReply::readyRead, this, [this, active] {
        if (reply != active)
            return;
        body += active->read(maxProbeBytes + 1 - body.size());
        if (body.size() > maxProbeBytes)
            active->abort();
    });
    connect(active, &QNetworkReply::finished, this, [this, active, fallback] {
        if (reply != active)
            return;
        timeout.stop();
        reply = nullptr;
        const auto status = active->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const bool ok = active->error() == QNetworkReply::NoError && status == 200;
        if (body.size() <= maxProbeBytes)
            body += active->read(maxProbeBytes + 1 - body.size());
        active->deleteLater();
        QString ip;
        Result result = Unavailable;
        if (ok && body.size() <= maxProbeBytes)
            result = fallback ? Verified : parseTorCheck(body, ip);
        body.clear();
        if (result == Unavailable && !fallback) {
            this->request(true);
            return;
        }
        emit finished(result, ip);
    });
    timeout.start(probeTimeoutMs);
}
