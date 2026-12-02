#include "WindowsProxy.h"

#include <QCoreApplication>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSettings>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wininet.h>

namespace {
QString tr(const char *text)
{
    return QCoreApplication::translate("WindowsProxy", text);
}

bool userProxyAllowed()
{
    const QSettings policy(R"(HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings)",
                           QSettings::Registry64Format);
    return policy.value("ProxySettingsPerUser", 1).toInt() == 1;
}

QString optionString(const INTERNET_PER_CONN_OPTIONW &option)
{
    return option.Value.pszValue ? QString::fromWCharArray(option.Value.pszValue) : QString{};
}
}

bool WindowsProxy::Settings::operator==(const Settings &other) const
{
    return flags == other.flags && server == other.server && bypass == other.bypass && pac == other.pac;
}

WindowsProxy::Recovery WindowsProxy::recovery(const Settings &current, const Settings &original, const Settings &applied)
{
    if (current == original)
        return AlreadyRestored;
    return current == applied ? RestoreOriginal : PreserveChanges;
}

bool WindowsProxy::readSettings(Settings &settings)
{
    INTERNET_PER_CONN_OPTIONW options[4]{};
    options[0].dwOption = INTERNET_PER_CONN_FLAGS_UI;
    options[1].dwOption = INTERNET_PER_CONN_PROXY_SERVER;
    options[2].dwOption = INTERNET_PER_CONN_PROXY_BYPASS;
    options[3].dwOption = INTERNET_PER_CONN_AUTOCONFIG_URL;
    INTERNET_PER_CONN_OPTION_LISTW list{};
    list.dwSize = sizeof(list);
    list.dwOptionCount = 4;
    list.pOptions = options;
    DWORD size = sizeof(list);
    const bool success = InternetQueryOptionW(nullptr, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, &size);
    if (success) {
        settings = {quint32(options[0].Value.dwValue), optionString(options[1]),
                    optionString(options[2]), optionString(options[3])};
    }
    for (int i = 1; i < 4; ++i) {
        if (options[i].Value.pszValue)
            GlobalFree(options[i].Value.pszValue);
    }
    return success;
}

bool WindowsProxy::writeSettings(const Settings &settings)
{
    if (!userProxyAllowed())
        return false;
    auto server = settings.server.toStdWString();
    auto bypass = settings.bypass.toStdWString();
    auto pac = settings.pac.toStdWString();
    INTERNET_PER_CONN_OPTIONW options[4]{};
    options[0].dwOption = INTERNET_PER_CONN_FLAGS;
    options[0].Value.dwValue = settings.flags;
    options[1].dwOption = INTERNET_PER_CONN_PROXY_SERVER;
    options[1].Value.pszValue = server.data();
    options[2].dwOption = INTERNET_PER_CONN_PROXY_BYPASS;
    options[2].Value.pszValue = bypass.data();
    options[3].dwOption = INTERNET_PER_CONN_AUTOCONFIG_URL;
    options[3].Value.pszValue = pac.data();
    INTERNET_PER_CONN_OPTION_LISTW list{};
    list.dwSize = sizeof(list);
    list.dwOptionCount = 4;
    list.pOptions = options;
    if (!InternetSetOptionW(nullptr, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, sizeof(list)))
        return false;
    InternetSetOptionW(nullptr, INTERNET_OPTION_PROXY_SETTINGS_CHANGED, nullptr, 0);
    InternetSetOptionW(nullptr, INTERNET_OPTION_REFRESH, nullptr, 0);
    return true;
}

bool WindowsProxy::readJournal(const QString &path, Settings &original, Settings &applied)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly))
        return false;
    const QByteArray bytes = file.read(32769);
    if (bytes.size() > 32768 || file.error() != QFileDevice::NoError)
        return false;
    const auto json = QJsonDocument::fromJson(bytes).object();
    const auto previous = json.value("original").toObject();
    const QString server = json.value("applied").toString();
    static const QRegularExpression target(R"(\Ahttps=127\.0\.0\.1:([1-9][0-9]{0,4})\z)");
    if (json.value("version").toInt() != 1 || previous.value("flags").toInt() != PROXY_TYPE_DIRECT
        || !previous.value("server").isString() || !previous.value("bypass").isString()
        || !previous.value("pac").isString() || !target.match(server).captured(1).toUShort())
        return false;
    original = {PROXY_TYPE_DIRECT, previous.value("server").toString(), previous.value("bypass").toString(),
                previous.value("pac").toString()};
    applied = {PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY, server, QString{}, QString{}};
    return true;
}

bool WindowsProxy::apply(const QString &journal, quint16 port, QString &error)
{
    if (!userProxyAllowed()) {
        error = tr("Windows uses a machine-wide proxy policy. Choose local SOCKS5.");
        return false;
    }

    Settings original;
    if (!port || QFile::exists(journal) || !readSettings(original)) {
        error = tr("The Windows proxy could not be prepared. Check recovery in Diagnostics.");
        return false;
    }
    if (original.flags != PROXY_TYPE_DIRECT) {
        error = tr("A Windows proxy, PAC or automatic detection is already enabled. Choose local SOCKS5.");
        return false;
    }
    const Settings applied{PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
                           QStringLiteral("https=127.0.0.1:%1").arg(port), QString{}, QString{}};
    const QJsonObject previous{{"flags", int(original.flags)}, {"server", original.server},
                               {"bypass", original.bypass}, {"pac", original.pac}};
    const QByteArray bytes = QJsonDocument(QJsonObject{{"version", 1}, {"original", previous},
                                                       {"applied", applied.server}}).toJson(QJsonDocument::Compact);
    QSaveFile file(journal);
    if (bytes.size() > 32768 || !file.open(QIODevice::WriteOnly)
        || file.write(bytes) != bytes.size() || !file.commit()) {
        error = tr("Unable to save the original Windows proxy settings.");
        return false;
    }

    Settings current;
    if (!readSettings(current) || !(current == original)) {
        error = tr("The Windows proxy configuration changed before it could be applied.");
        return false;
    }
    if (!writeSettings(applied) || !isApplied(journal)) {
        error = tr("Windows did not apply the requested HTTPS proxy.");
        return false;
    }
    return true;
}

bool WindowsProxy::restore(const QString &journal, QString &error)
{
    if (!QFile::exists(journal))
        return true;
    Settings original, applied, current;
    if (!readJournal(journal, original, applied) || !readSettings(current)) {
        error = tr("Automatic proxy recovery is unavailable. Check Windows proxy settings.");
        return false;
    }
    switch (recovery(current, original, applied)) {
    case PreserveChanges:
        if (current.server == applied.server) {
            error = tr("Windows proxy settings were edited and still reference Tor Link. Check them manually.");
            return false;
        }
        break;
    case RestoreOriginal:
        if (!writeSettings(original) || !readSettings(current) || !(current == original)) {
            error = tr("Windows proxy restoration failed. Check Windows proxy settings.");
            return false;
        }
        break;
    case AlreadyRestored:
        break;
    }
    if (!QFile::remove(journal)) {
        error = tr("Unable to clear the Windows proxy recovery journal.");
        return false;
    }
    return true;
}

bool WindowsProxy::isApplied(const QString &journal)
{
    Settings original, applied, current;
    return readJournal(journal, original, applied) && readSettings(current) && current == applied;
}
