#include "TorController.h"
#include "WindowsProxy.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMessageAuthenticationCode>
#include <QNetworkProxy>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QSslSocket>
#include <algorithm>

namespace {

constexpr auto lyrebirdPath = "tor/pluggable_transports/lyrebird.exe";
constexpr auto controlPortFile = "control-port";
constexpr auto controlCookieFile = "control-cookie";
constexpr auto maxControlReply = 8192;
constexpr auto maxBundleConfig = 256 * 1024;
constexpr auto controlTimeoutMs = 12000;
constexpr auto stopTimeoutMs = 3000;

bool supportedTransport(const QString &transport)
{
    static const QStringList transports{"obfs4", "snowflake", "webtunnel", "meek_lite"};
    return transports.contains(transport);
}

QString torQuote(QString path)
{
    path.replace('\\', '/').replace('"', "\\\"");
    return '"' + path + '"';
}

}

TorController::TorController(QObject *parent) : QObject(parent)
{
    process.setProcessChannelMode(QProcess::MergedChannels);
    control.setProxy(QNetworkProxy(QNetworkProxy::NoProxy));
    control.setReadBufferSize(maxControlReply + 1);
    deadline.setSingleShot(true);
    poll.setInterval(500);
    retry.setSingleShot(true);
    health.setInterval(90000);

    connect(&retry, &QTimer::timeout, this, &TorController::startNext);
    connect(&health, &QTimer::timeout, this, &TorController::verifyConnection);
    connect(&probe, &ConnectionProbe::finished, this, &TorController::verificationFinished);
    connect(&poll, &QTimer::timeout, this, &TorController::pollControl);
    connect(&deadline, &QTimer::timeout, this, [this] {
        if (endingAttempt) {
            process.kill();
        } else {
            const QString reason = controlStep < Bootstrap ? tr("Tor control connection timed out.")
                                 : bootstrap < 0 ? tr("Tor did not report bootstrap progress.")
                                                 : tr("Tor startup timed out at %1%.").arg(bootstrap);
            endAttempt(reason);
        }
    });
    connect(&process, &QProcess::started, this, [this] {
        if (endingAttempt) {
            process.kill();
            return;
        }
        const auto written = process.write(startupConfig);
        const auto size = startupConfig.size();
        startupConfig.clear();
        if (written == size)
            process.closeWriteChannel();
        else
            endAttempt(tr("Unable to pass the configuration to Tor."));
    });
    connect(&process, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            if (!endingAttempt)
                emit logUpdated(tr("Unable to start the Tor executable."));
            attempts.clear();
            processEnded();
        } else if (error == QProcess::WriteError) {
            endAttempt(tr("Unable to pass the configuration to Tor."));
        }
    });
    connect(&process, &QProcess::finished, this, [this](int exitCode, QProcess::ExitStatus) {
        readStartupDiagnostics();
        if (!endingAttempt)
            emit logUpdated(startupFailure.isEmpty() ? tr("Tor exited (code %1).").arg(exitCode) : startupFailure);
        processEnded();
    });
    connect(&process, &QProcess::readyReadStandardOutput, this, &TorController::readStartupDiagnostics);
    connect(&control, &QTcpSocket::connected, this, [this] {
        quint32 random[8];
        QRandomGenerator::system()->generate(random, random + 8);
        nonce = QByteArray(reinterpret_cast<const char *>(random), sizeof(random));
        sendControl(Challenge, "AUTHCHALLENGE SAFECOOKIE " + nonce.toHex());
    });
    connect(&control, &QTcpSocket::readyRead, this, &TorController::readControl);
    connect(&control, &QTcpSocket::errorOccurred, this, [this](QAbstractSocket::SocketError) {
        if (!endingAttempt && (starting() || currentState == Connected))
            endAttempt(tr("The local Tor control connection was lost."));
    });
    connect(&control, &QTcpSocket::disconnected, this, [this] {
        if (!endingAttempt && (starting() || currentState == Connected))
            endAttempt(tr("The local Tor control connection was closed."));
    });
}

TorController::~TorController()
{
    probe.cancel();
    restoreProxy(false);
    control.disconnect(this);
    process.disconnect(this);
    control.abort();
    if (process.state() == QProcess::NotRunning)
        return;
    if (!ownsProcess || !process.waitForFinished(stopTimeoutMs)) {
        process.kill();
        process.waitForFinished(stopTimeoutMs);
    }
}

bool TorController::parseBridges(const QString &text, QList<Attempt> &profiles, int &invalidLine)
{
    static const QRegularExpression ascii(R"([^\x20-\x7e])");
    static const QRegularExpression fields(
        R"bridge(\A(?:Bridge +)?(?:([a-z0-9_]+) +)?(\[[0-9a-f:.]+\]|[0-9.]+):([0-9]{1,5})(?: +([a-f0-9]{40}))?((?: +[a-z0-9_-]+=[^ "#\\]+)*)\z)bridge",
        QRegularExpression::CaseInsensitiveOption);
    invalidLine = 0;
    if (text.size() > maxBridgeTextSize)
        return false;

    QList<Attempt> parsed;
    int lineNumber = 0;
    for (QString line : text.split('\n')) {
        ++lineNumber;
        if (lineNumber == 1 && line.startsWith(QChar(QChar::ByteOrderMark)))
            line.remove(0, 1);
        if (line.endsWith('\r'))
            line.chop(1);
        line.replace('\t', ' ');
        if (line.trimmed().startsWith('#'))
            continue;
        if (line.size() > 4096 || ascii.match(line).hasMatch()) {
            invalidLine = lineNumber;
            return false;
        }
        line = line.simplified();
        if (line.isEmpty())
            continue;
        const auto match = fields.match(line);
        const QString transport = match.captured(1).toLower();
        const QString host = match.captured(2);
        const bool ipv6 = host.startsWith('[');
        const QHostAddress address(ipv6 ? host.mid(1, host.size() - 2) : host);
        const int port = match.captured(3).toInt();
        const QString options = match.captured(5);
        if (!match.hasMatch() || address.protocol() != (ipv6 ? QAbstractSocket::IPv6Protocol : QAbstractSocket::IPv4Protocol)
            || port < 1 || port > 65535
            || (transport.isEmpty() ? !options.isEmpty() : !supportedTransport(transport))) {
            invalidLine = lineNumber;
            return false;
        }

        const QString normalizedHost = ipv6 ? '[' + address.toString() + ']' : address.toString();
        const QString fingerprint = match.captured(4);
        QString bridge = normalizedHost + ':' + QString::number(port);
        if (!fingerprint.isEmpty())
            bridge += ' ' + fingerprint.toUpper();
        if (!transport.isEmpty())
            bridge.prepend(transport + ' ');
        bridge += options;

        auto profile = std::find_if(parsed.begin(), parsed.end(), [&](const Attempt &attempt) {
            return attempt.transport == transport;
        });
        if (profile == parsed.end())
            parsed.append(Attempt{transport, {bridge}});
        else if (!profile->bridges.contains(bridge))
            profile->bridges.append(bridge);
    }
    profiles = parsed;
    return true;
}

QList<TorController::Attempt> TorController::bundledProfiles(const QByteArray &json)
{
    if (json.size() > maxBundleConfig)
        return {};
    const auto config = QJsonDocument::fromJson(json).object();
    const auto bridges = config.value("bridges").toObject();
    QStringList names{"obfs4", "snowflake", "webtunnel", "meek", "meek-azure", "meek_lite"};
    const QString preferred = config.value("recommendedDefault").toString();
    if (names.removeOne(preferred))
        names.prepend(preferred);

    QList<Attempt> profiles;
    for (const QString &name : names) {
        const QString transport = name.startsWith("meek") ? QStringLiteral("meek_lite") : name;
        const QJsonArray rows = bridges.value(name).toArray();
        if (rows.isEmpty())
            continue;
        QStringList lines;
        for (const auto &row : rows)
            lines.append(row.toString());
        QList<Attempt> parsed;
        int invalidLine;
        if (parseBridges(lines.join('\n'), parsed, invalidLine) && parsed.size() == 1
            && parsed.first().transport == transport) {
            auto existing = std::find_if(profiles.begin(), profiles.end(), [&](const Attempt &attempt) {
                return attempt.transport == transport;
            });
            if (existing == profiles.end()) {
                profiles.append(parsed.first());
            } else {
                for (const auto &bridge : parsed.first().bridges) {
                    if (!existing->bridges.contains(bridge))
                        existing->bridges.append(bridge);
                }
            }
        }
    }
    return profiles;
}

QByteArray TorController::configuration(const Attempt &attempt, const QString &dataPath, const QString &runtimePath,
                                        bool windowsProxy)
{
    const QDir runtimeDir(runtimePath);
    QString config = "ClientOnly 1\nDisableNetwork 1\nSocksPort 127.0.0.1:auto\n"
                     "SafeSocks 1\nSafeLogging 1\nLog warn stdout\nGeoIPFile data/geoip\nGeoIPv6File data/geoip6\n"
                     "ControlPort 127.0.0.1:auto\nCookieAuthentication 1\n";
    if (windowsProxy)
        config += "HTTPTunnelPort 127.0.0.1:auto\n";
    config += "DataDirectory " + torQuote(dataPath) + '\n';
    config += "ControlPortWriteToFile " + torQuote(runtimeDir.filePath(controlPortFile)) + '\n';
    config += "CookieAuthFile " + torQuote(runtimeDir.filePath(controlCookieFile)) + '\n';
    if (!attempt.bridges.isEmpty()) {
        config += "UseBridges 1\n";
        if (!attempt.transport.isEmpty())
            config += "ClientTransportPlugin " + attempt.transport + " exec " + lyrebirdPath + '\n';
        for (const QString &bridge : attempt.bridges)
            config += "Bridge " + bridge + '\n';
    }
    return config.toUtf8();
}

void TorController::startTor(Mode mode, const QString &bridges, bool windowsProxy, const QString &transport)
{
    if (currentState != Idle && currentState != Error)
        return;

    QList<Attempt> profiles;
    if (mode == CustomBridges) {
        int invalidLine;
        if (!parseBridges(bridges, profiles, invalidLine)) {
            emit logUpdated(invalidLine ? tr("Invalid or unsupported bridge on line %1.").arg(invalidLine)
                                        : tr("The custom bridge list is too large."));
            setState(Error);
            return;
        }
        if (profiles.isEmpty()) {
            emit logUpdated(tr("Enter at least one custom bridge."));
            setState(Error);
            return;
        }
    }

    const QDir bundle(QCoreApplication::applicationDirPath() + "/tor-runtime");
    const auto executable = bundle.filePath("tor/tor.exe");
    if (!QFileInfo(executable).isFile()) {
        emit logUpdated(tr("The Tor Expert Bundle is missing from tor-runtime."));
        setState(Error);
        return;
    }
    if (mode == Automatic || mode == DirectOnly)
        profiles.append(Attempt{});
    if (mode == Automatic || mode == BundledBridges) {
        QFile file(bundle.filePath("tor/pluggable_transports/pt_config.json"));
        if (file.open(QIODevice::ReadOnly))
            profiles.append(bundledProfiles(file.read(maxBundleConfig + 1)));
        if (mode == BundledBridges && !transport.isEmpty()) {
            profiles.erase(std::remove_if(profiles.begin(), profiles.end(), [&](const Attempt &attempt) {
                return attempt.transport != transport;
            }), profiles.end());
        }
        if (profiles.isEmpty() || (profiles.size() == 1 && mode == Automatic))
            emit logUpdated(mode == BundledBridges && !transport.isEmpty()
                ? tr("The selected bridge transport has no profile in this bundle.")
                : tr("No supported bridge profiles are available in the bundle."));
        if (profiles.isEmpty()) {
            setState(Error);
            return;
        }
    }

    const QString localData = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    dataPath = QDir(localData).filePath("tor");
    if (localData.isEmpty() || !QDir().mkpath(dataPath)) {
        emit logUpdated(tr("Unable to create the Tor data directory."));
        setState(Error);
        return;
    }

    process.setProgram(executable);
    process.setWorkingDirectory(bundle.path());
    proxyJournal = QDir(localData).filePath("proxy-recovery.json");
    if (windowsProxy && QFile::exists(proxyJournal)) {
        recoverSystemProxy();
        if (QFile::exists(proxyJournal)) {
            setState(Error);
            return;
        }
    }
    useWindowsProxy = windowsProxy;
    attempts = profiles;
    setState(Connecting);
    startNext();
}
void TorController::stopTor()
{
    if (currentState == Idle || currentState == Error || currentState == Stopping)
        return;
    retry.stop();
    attempts.clear();
    setState(Stopping);
    endAttempt(tr("Disconnecting from Tor."));
}

void TorController::startNext()
{
    while (currentState == Connecting && !attempts.isEmpty()) {
        const Attempt attempt = attempts.takeFirst();
        if (!attempt.transport.isEmpty()
            && !QFileInfo(QDir(process.workingDirectory()).filePath(lyrebirdPath)).isFile()) {
            emit logUpdated(tr("Lyrebird is missing for %1.").arg(attempt.transport));
            continue;
        }

        runtime = std::make_unique<QTemporaryDir>(QDir(dataPath).filePath("session-XXXXXX"));
        if (!runtime->isValid()) {
            emit logUpdated(tr("Unable to create the Tor runtime directory."));
            break;
        }
        QFile defaults(runtime->filePath("defaults"));
        if (!defaults.open(QIODevice::WriteOnly | QIODevice::NewOnly)) {
            emit logUpdated(tr("Unable to write the Tor defaults file."));
            break;
        }
        defaults.close();

        startupConfig = configuration(attempt, dataPath, runtime->path(), useWindowsProxy);
        process.setArguments({"--defaults-torrc", defaults.fileName(), "-f", "-",
                              "--__OwningControllerProcess", QString::number(QCoreApplication::applicationPid())});
        bootstrapTimeoutMs = attempt.bridges.isEmpty() ? 55000 : 95000;
        deadline.start(controlTimeoutMs);
        poll.start();
        emit progressChanged(-1);
        emit logUpdated(tr("Connecting via %1.").arg(attempt.bridges.isEmpty() ? tr("direct Tor")
                                    : attempt.transport.isEmpty() ? tr("vanilla bridges") : attempt.transport));
        if (currentState != Connecting)
            return;
        process.start();
        return;
    }
    attempts.clear();
    runtime.reset();
    if (currentState == Connecting)
        setState(Error);
}

void TorController::endAttempt(const QString &reason)
{
    if (endingAttempt)
        return;
    endingAttempt = true;
    deadline.stop();
    poll.stop();
    health.stop();
    probe.cancel();
    emit logUpdated(reason);
    if (currentState == Connected) {
        failedSession = true;
        setState(Stopping);
    }
    restoreProxy();
    control.abort();
    if (process.state() == QProcess::NotRunning)
        processEnded();
    else if (ownsProcess)
        deadline.start(stopTimeoutMs);
    else
        process.kill();
}

void TorController::processEnded()
{
    const bool lostConnection = currentState == Connected;
    endingAttempt = true;
    deadline.stop();
    poll.stop();
    health.stop();
    probe.cancel();
    restoreProxy();
    control.abort();
    runtime.reset();
    cookie.clear();
    nonce.clear();
    controlReply.clear();
    startupConfig.clear();
    diagnosticTail.clear();
    startupFailure.clear();
    controlStep = Waiting;
    replyPending = false;
    ownsProcess = false;
    socksPort = 0;
    httpPort = 0;
    bootstrap = -1;
    endingAttempt = false;
    if (starting() && !attempts.isEmpty()) {
        setState(Connecting);
        retry.start(0);
    } else {
        const bool failed = starting() || lostConnection || failedSession;
        failedSession = false;
        setState(failed ? Error : Idle);
    }
}

quint16 TorController::controlPort(const QByteArray &file)
{
    static const QRegularExpression endpoint(R"(\APORT=127\.0\.0\.1:([0-9]{1,5})\z)");
    return endpoint.match(QString::fromLatin1(file.trimmed())).captured(1).toUShort();
}

quint16 TorController::listenerPort(const QByteArray &reply, bool httpTunnel)
{
    static const QRegularExpression endpoint(R"port(\A"127\.0\.0\.1:([0-9]{1,5})"\r\n250 OK\r\n\z)port");
    const QByteArray prefix = httpTunnel ? "250-net/listeners/httptunnel=" : "250-net/listeners/socks=";
    return reply.startsWith(prefix)
        ? endpoint.match(QString::fromLatin1(reply.mid(prefix.size()))).captured(1).toUShort()
        : 0;
}

int TorController::bootstrapProgress(const QByteArray &reply)
{
    static const QRegularExpression progress(R"(\A250-status/bootstrap-phase=(?:NOTICE|WARN) BOOTSTRAP PROGRESS=([0-9]{1,3})(?: |\r\n))");
    const auto match = progress.match(QString::fromLatin1(reply));
    const int value = match.captured(1).toInt();
    return match.hasMatch() && value <= 100 && reply.endsWith("250 OK\r\n") ? value : -1;
}

QByteArray TorController::safeCookieProof(const QByteArray &reply, const QByteArray &cookie, const QByteArray &nonce)
{
    static const QRegularExpression response(
        R"(\A250 AUTHCHALLENGE SERVERHASH=([0-9a-fA-F]{64}) SERVERNONCE=([0-9a-fA-F]{64})\r\n\z)");
    const auto match = response.match(QString::fromLatin1(reply));
    if (!match.hasMatch() || cookie.size() != 32 || nonce.size() != 32)
        return {};
    const auto expected = QByteArray::fromHex(match.captured(1).toLatin1());
    const auto message = cookie + nonce + QByteArray::fromHex(match.captured(2).toLatin1());
    const auto actual = QMessageAuthenticationCode::hash(message, "Tor safe cookie authentication server-to-controller hash",
                                                         QCryptographicHash::Sha256);
    unsigned char difference = 0;
    for (qsizetype i = 0; i < actual.size(); ++i)
        difference |= static_cast<unsigned char>(actual[i] ^ expected[i]);
    if (difference != 0)
        return {};
    return QMessageAuthenticationCode::hash(message, "Tor safe cookie authentication controller-to-server hash",
                                             QCryptographicHash::Sha256).toHex();
}

void TorController::pollControl()
{
    if (controlStep == Waiting && control.state() == QAbstractSocket::UnconnectedState) {
        QFile portFile(runtime->filePath(controlPortFile));
        QFile cookieFile(runtime->filePath(controlCookieFile));
        if (!portFile.open(QIODevice::ReadOnly) || !cookieFile.open(QIODevice::ReadOnly))
            return;
        const QByteArray endpoint = portFile.read(128);
        const quint16 port = endpoint.size() < 128 ? controlPort(endpoint) : 0;
        cookie = cookieFile.read(33);
        if (port && cookie.size() == 32)
            control.connectToHost(QHostAddress::LocalHost, port);
    } else if (controlStep == Bootstrap && !replyPending) {
        sendControl(Bootstrap, "GETINFO status/bootstrap-phase");
    }
}

void TorController::sendControl(ControlStep step, const QByteArray &command)
{
    controlStep = step;
    replyPending = true;
    const QByteArray line = command + "\r\n";
    if (control.write(line) != line.size())
        endAttempt(tr("Unable to send a command to Tor."));
}

void TorController::readControl()
{
    while (!endingAttempt && control.canReadLine()) {
        const QByteArray line = control.readLine();
        if (!replyPending || controlReply.size() + line.size() > maxControlReply || !line.endsWith("\r\n")
            || !line.startsWith("250")
            || (line[3] != ' ' && line[3] != '-')) {
            endAttempt(controlStep == Challenge || controlStep == Authenticate
                           ? tr("Tor control authentication failed.")
                           : tr("Tor returned an unexpected control reply."));
            return;
        }
        controlReply += line;
        if (line[3] == ' ') {
            const QByteArray reply = controlReply;
            controlReply.clear();
            replyPending = false;
            handleControlReply(reply);
        }
    }
    if (controlReply.size() + control.bytesAvailable() > maxControlReply)
        endAttempt(tr("Tor returned an oversized control reply."));
}

void TorController::readStartupDiagnostics()
{
    while (process.bytesAvailable() > 0) {
        const QByteArray chunk = process.read(4096);
        if (chunk.isEmpty())
            break;
        if (!starting() || !startupFailure.isEmpty())
            continue;
        const QByteArray text = diagnosticTail + chunk;
        if (text.contains("Failed to parse/validate config"))
            startupFailure = tr("Tor rejected its configuration. Check the bridge profile and bundle.");
        if (text.contains("Could not bind to"))
            startupFailure = tr("Tor could not open a local listener.");
        diagnosticTail = text.right(64);
    }
}

void TorController::handleControlReply(const QByteArray &reply)
{
    if (controlStep >= Authenticate && controlStep <= EnableNetwork && reply != "250 OK\r\n") {
        endAttempt(tr("Tor did not acknowledge a control command."));
        return;
    }

    switch (controlStep) {
    case Challenge: {
        const QByteArray proof = safeCookieProof(reply, cookie, nonce);
        cookie.clear();
        nonce.clear();
        if (proof.isEmpty())
            endAttempt(tr("Tor control authentication failed."));
        else
            sendControl(Authenticate, "AUTHENTICATE " + proof);
        return;
    }
    case Authenticate:
        sendControl(Own, "TAKEOWNERSHIP");
        return;
    case Own:
        ownsProcess = true;
        sendControl(ResetOwner, "RESETCONF __OwningControllerProcess");
        return;
    case ResetOwner:
        sendControl(EnableNetwork, "SETCONF DisableNetwork=0");
        return;
    case EnableNetwork:
        setState(Bootstrapping);
        deadline.start(bootstrapTimeoutMs);
        sendControl(Bootstrap, "GETINFO status/bootstrap-phase");
        return;
    case Bootstrap: {
        const int progress = bootstrapProgress(reply);
        if (progress > bootstrap) {
            bootstrap = progress;
            emit progressChanged(progress);
            emit logUpdated(tr("Tor bootstrap: %1%.").arg(progress));
        }
        if (progress == 100)
            sendControl(Socks, "GETINFO net/listeners/socks");
        return;
    }
    case Socks:
        socksPort = listenerPort(reply);
        if (!socksPort) {
            endAttempt(tr("Tor did not report a loopback SOCKS5 listener."));
            return;
        }
        if (useWindowsProxy) {
            sendControl(HttpTunnel, "GETINFO net/listeners/httptunnel");
            return;
        }
        verifyConnection();
        return;
    case HttpTunnel:
        httpPort = listenerPort(reply, true);
        if (!httpPort)
            endAttempt(tr("Tor did not report a loopback HTTP CONNECT listener."));
        else
            verifyConnection();
        return;
    case Waiting:
    case Ready:
        endAttempt(tr("Tor returned an unsolicited control reply."));
        return;
    }
}

void TorController::verifyConnection()
{
    if (!QSslSocket::supportsSsl()) {
        attempts.clear();
        endAttempt(tr("The Qt TLS backend is unavailable. Check the installed TLS plugin."));
        return;
    }
    if (currentState == Connected && useWindowsProxy && !WindowsProxy::isApplied(proxyJournal)) {
        endAttempt(tr("Windows proxy settings changed. The Tor session was stopped."));
        return;
    }
    if (currentState != Connected) {
        poll.stop();
        deadline.stop();
        controlStep = Ready;
        setState(Verifying);
        emit logUpdated(tr("Checking HTTPS through Tor."));
    }
    if (!endingAttempt && (currentState == Verifying || currentState == Connected))
        probe.start(useWindowsProxy ? httpPort : socksPort, useWindowsProxy);
}

void TorController::verificationFinished(ConnectionProbe::Result result, const QString &ip)
{
    if (currentState != Verifying && currentState != Connected)
        return;
    if (result == ConnectionProbe::NotTor) {
        endAttempt(tr("Tor Check reported that the request did not exit through Tor."));
        return;
    }
    if (result == ConnectionProbe::Unavailable) {
        emit verificationChanged({}, false);
        if (currentState == Verifying)
            endAttempt(tr("Tor bootstrapped, but neither HTTPS check succeeded through the local proxy."));
        else
            emit logUpdated(tr("The latest HTTPS checks failed. The local proxy remains open."));
        return;
    }
    if (currentState == Verifying) {
        if (useWindowsProxy) {
            QString error;
            proxyTransaction = true;
            if (!WindowsProxy::apply(proxyJournal, httpPort, error)) {
                attempts.clear();
                endAttempt(error);
                return;
            }
        }
        attempts.clear();
        setState(Connected);
        health.start();
        emit logUpdated(useWindowsProxy ? tr("Windows HTTPS proxy applied.") : tr("Local SOCKS5 is ready."));
    }
    emit verificationChanged(ip, true);
}

void TorController::recoverSystemProxy()
{
    const QString localData = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    if (localData.isEmpty())
        return;
    const QString journal = QDir(localData).filePath("proxy-recovery.json");
    if (!QFile::exists(journal))
        return;
    QString error;
    if (WindowsProxy::restore(journal, error))
        emit logUpdated(tr("Previous Windows proxy session recovery completed."));
    else
        emit logUpdated(error);
}

void TorController::restoreProxy(bool reportError)
{
    if (!proxyTransaction)
        return;
    proxyTransaction = false;
    QString error;
    if (!WindowsProxy::restore(proxyJournal, error) && reportError)
        emit logUpdated(error);
}

void TorController::setState(State state)
{
    if (state != currentState) {
        currentState = state;
        emit stateChanged(state);
    }
}
