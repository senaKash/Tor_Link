#include "../TorController.h"
#include "../WindowsProxy.h"

#include <QtTest>

class TorControllerTest : public QObject
{
    Q_OBJECT

private slots:
    void parsesAndGroupsBridges();
    void rejectsUnsafeBridge_data();
    void rejectsUnsafeBridge();
    void readsBundledProfiles();
    void limitsConfigurationToLocalClient();
    void acceptsOnlyLoopbackEndpoints();
    void readsBootstrapProgress();
    void verifiesSafeCookieBeforeSendingProof();
    void customModeRequiresBridges();
    void cancelClearsPendingAttempts();
    void httpsCheckDistinguishesUnavailableAndNotTor();
    void proxyRecoveryPreservesExternalChanges();
    void bootstrapAloneIsNotConnected();
    void controllerRetriesAfterProcessExit();
    void failedVerificationNeverPublishesProxy();
    void successfulVerificationPublishesProxy();
    void httpTunnelIsOptIn();
};

void TorControllerTest::parsesAndGroupsBridges()
{
    QList<TorController::Attempt> profiles;
    int line;
    QVERIFY(TorController::parseBridges(
        QString(QChar(QChar::ByteOrderMark)) + "# test bridges\r\n"
        "Bridge OBFS4\t192.0.2.1:443 0123456789abcdef0123456789abcdef01234567 cert=abc iat-mode=0\r\n"
        "obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=abc iat-mode=0\n"
        "webtunnel [2001:db8::1]:443 url=https://example.com/bridge ver=0.0.1\n"
        "192.0.2.2:443",
        profiles, line));
    QCOMPARE(line, 0);
    QCOMPARE(profiles.size(), 3);
    QCOMPARE(profiles[0].transport, QStringLiteral("obfs4"));
    QCOMPARE(profiles[0].bridges.size(), 1);
    QCOMPARE(profiles[1].transport, QStringLiteral("webtunnel"));
    QVERIFY(profiles[1].bridges.first().contains("[2001:db8::1]:443"));
    QVERIFY(profiles[2].transport.isEmpty());
}

void TorControllerTest::rejectsUnsafeBridge_data()
{
    QTest::addColumn<QString>("bridge");
    QTest::newRow("unsupported") << QStringLiteral("obfs3 192.0.2.1:443");
    QTest::newRow("invalid IPv4") << QStringLiteral("obfs4 999.0.2.1:443");
    QTest::newRow("invalid IPv6") << QStringLiteral("obfs4 [192.0.2.1]:443");
    QTest::newRow("invalid port") << QStringLiteral("obfs4 192.0.2.1:65536");
    QTest::newRow("torrc directive") << QStringLiteral("SocksPort 0.0.0.0:9050");
    QTest::newRow("continuation") << QStringLiteral("obfs4 192.0.2.1:443 cert=abc\\");
    QTest::newRow("control character") << QStringLiteral("obfs4 192.0.2.1:443 cert=x\rDisableNetwork=0");
    QTest::newRow("bare option") << QStringLiteral("obfs4 192.0.2.1:443 option");
    QTest::newRow("vanilla option") << QStringLiteral("192.0.2.1:443 cert=abc");
}

void TorControllerTest::rejectsUnsafeBridge()
{
    QFETCH(QString, bridge);
    QList<TorController::Attempt> profiles;
    int line;
    QVERIFY(!TorController::parseBridges("192.0.2.2:443\n" + bridge, profiles, line));
    QCOMPARE(line, 2);
    QVERIFY(profiles.isEmpty());
}

void TorControllerTest::readsBundledProfiles()
{
    const auto profiles = TorController::bundledProfiles(R"json({
        "recommendedDefault": "snowflake",
        "pluggableTransports": {"lyrebird": "ClientTransportPlugin snowflake exec example.exe"},
        "bridges": {
            "snowflake": ["snowflake 192.0.2.1:80 url=https://example.com/"],
            "obfs4": ["obfs4 192.0.2.2:443 cert=abc"],
            "webtunnel": ["192.0.2.3:443"],
            "meek": ["meek_lite 192.0.2.4:443 url=https://example.com/"],
            "meek-azure": ["meek_lite 192.0.2.4:443 url=https://example.com/"]
        }
    })json");
    QCOMPARE(profiles.size(), 3);
    QCOMPARE(profiles[0].transport, QStringLiteral("snowflake"));
    QCOMPARE(profiles[1].transport, QStringLiteral("obfs4"));
    QCOMPARE(profiles[2].transport, QStringLiteral("meek_lite"));
    QCOMPARE(profiles[2].bridges.size(), 1);
    QVERIFY(TorController::bundledProfiles("{broken").isEmpty());
}

void TorControllerTest::limitsConfigurationToLocalClient()
{
    const TorController::Attempt bridge{"snowflake", {"snowflake 192.0.2.1:80"}};
    const auto config = TorController::configuration(bridge, "C:/tor state", "C:/tor state/session");
    QVERIFY(config.contains("SocksPort 127.0.0.1:auto\n"));
    QVERIFY(config.contains("ControlPort 127.0.0.1:auto\n"));
    QVERIFY(config.contains("CookieAuthentication 1\n"));
    QVERIFY(config.contains("DisableNetwork 1\n"));
    QVERIFY(config.contains("SafeSocks 1\n"));
    QVERIFY(config.contains("CookieAuthFile \"C:/tor state/session/control-cookie\"\n"));
    QVERIFY(config.contains("ClientTransportPlugin snowflake exec tor/pluggable_transports/lyrebird.exe\n"));
    QVERIFY(config.contains("UseBridges 1\n"));
    QVERIFY(config.contains("Bridge snowflake 192.0.2.1:80\n"));
    const auto direct = TorController::configuration(TorController::Attempt{}, "C:/tor state", "C:/tor state/session");
    QVERIFY(!direct.contains("UseBridges"));
    QVERIFY(!direct.contains("ClientTransportPlugin"));
}

void TorControllerTest::acceptsOnlyLoopbackEndpoints()
{
    QCOMPARE(TorController::controlPort("PORT=127.0.0.1:61900\n"), quint16(61900));
    QCOMPARE(TorController::controlPort("PORT=127.0.0.1:65536\n"), quint16(0));
    QCOMPARE(TorController::controlPort("PORT=0.0.0.0:61900\n"), quint16(0));
    QCOMPARE(TorController::listenerPort("250-net/listeners/socks=\"127.0.0.1:61905\"\r\n250 OK\r\n"), quint16(61905));
    QCOMPARE(TorController::listenerPort("250-net/listeners/socks=\"0.0.0.0:61905\"\r\n250 OK\r\n"), quint16(0));
    QCOMPARE(TorController::listenerPort("250-net/listeners/socks=\"127.0.0.1:61905\"\r\n"), quint16(0));
}

void TorControllerTest::readsBootstrapProgress()
{
    QCOMPARE(TorController::bootstrapProgress(
                 "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"\r\n250 OK\r\n"), 100);
    QCOMPARE(TorController::bootstrapProgress(
                 "250-status/bootstrap-phase=WARN BOOTSTRAP PROGRESS=15 TAG=handshake\r\n250 OK\r\n"), 15);
    QCOMPARE(TorController::bootstrapProgress(
                 "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=101 TAG=done\r\n250 OK\r\n"), -1);
}

void TorControllerTest::verifiesSafeCookieBeforeSendingProof()
{
    const auto cookie = QByteArray::fromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto nonce = QByteArray::fromHex("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f");
    const QByteArray reply =
        "250 AUTHCHALLENGE SERVERHASH=3c8780ab52365c0d080750447e5f64dabc00428c6c434579c2043e18c1f85389"
        " SERVERNONCE=404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f\r\n";
    QCOMPARE(TorController::safeCookieProof(reply, cookie, nonce),
             QByteArray("b47642df2d5abb84f69e6d02d41bed6b44aee33e69562528a82166fc98bc0b1e"));
    QVERIFY(TorController::safeCookieProof(reply, cookie, QByteArray(32, 'x')).isEmpty());
    QVERIFY(TorController::safeCookieProof(reply, cookie.left(31), nonce).isEmpty());
}

void TorControllerTest::customModeRequiresBridges()
{
    TorController controller;
    QSignalSpy stateChanges(&controller, &TorController::stateChanged);
    QSignalSpy log(&controller, &TorController::logUpdated);
    controller.startTor(TorController::CustomBridges, "# comment only");
    QCOMPARE(controller.state(), TorController::Error);
    QVERIFY(controller.attempts.isEmpty());
    QCOMPARE(stateChanges.count(), 1);
    QCOMPARE(log.count(), 1);
}

void TorControllerTest::cancelClearsPendingAttempts()
{
    TorController controller;
    controller.attempts.append(TorController::Attempt{});
    controller.setState(TorController::Connecting);
    controller.stopTor();
    QCOMPARE(controller.state(), TorController::Idle);
    QCOMPARE(controller.proxyPort(), quint16(0));
    QVERIFY(controller.attempts.isEmpty());
    QVERIFY(!controller.retry.isActive());
}

void TorControllerTest::httpsCheckDistinguishesUnavailableAndNotTor()
{
    QString ip;
    QCOMPARE(ConnectionProbe::parseTorCheck(R"({"IsTor":true,"IP":"2001:db8::1"})", ip),
             ConnectionProbe::Verified);
    QCOMPARE(ip, QStringLiteral("2001:db8::1"));
    QCOMPARE(ConnectionProbe::parseTorCheck(R"({"IsTor":false,"IP":"192.0.2.1"})", ip),
             ConnectionProbe::NotTor);
    QVERIFY(ip.isEmpty());
    QCOMPARE(ConnectionProbe::parseTorCheck(R"({"IsTor":false})", ip), ConnectionProbe::NotTor);
    QCOMPARE(ConnectionProbe::parseTorCheck(R"({"IsTor":true,"IP":"invalid"})", ip),
             ConnectionProbe::Unavailable);
}

void TorControllerTest::proxyRecoveryPreservesExternalChanges()
{
    const WindowsProxy::Settings original{1, "old.example:8080", QString{}, QString{}};
    const WindowsProxy::Settings applied{3, "https=127.0.0.1:12345", QString{}, QString{}};
    auto edited = applied;
    edited.bypass = QStringLiteral("example.test");
    QCOMPARE(WindowsProxy::recovery(applied, original, applied), WindowsProxy::RestoreOriginal);
    QCOMPARE(WindowsProxy::recovery(original, original, applied), WindowsProxy::AlreadyRestored);
    QCOMPARE(WindowsProxy::recovery(edited, original, applied), WindowsProxy::PreserveChanges);
}

void TorControllerTest::bootstrapAloneIsNotConnected()
{
    TorController controller;
    controller.setState(TorController::Bootstrapping);
    controller.socksPort = 12345;
    QCOMPARE(controller.proxyPort(), quint16(0));
}

void TorControllerTest::controllerRetriesAfterProcessExit()
{
    TorController controller;
    controller.attempts.append(TorController::Attempt{});
    controller.setState(TorController::Bootstrapping);
    controller.processEnded();
    QCOMPARE(controller.state(), TorController::Connecting);
    QVERIFY(controller.retry.isActive());
}

void TorControllerTest::failedVerificationNeverPublishesProxy()
{
    TorController controller;
    controller.setState(TorController::Verifying);
    controller.socksPort = 12345;
    controller.verificationFinished(ConnectionProbe::Unavailable, {});
    QCOMPARE(controller.state(), TorController::Error);
    QCOMPARE(controller.proxyPort(), quint16(0));
}

void TorControllerTest::successfulVerificationPublishesProxy()
{
    TorController controller;
    controller.setState(TorController::Verifying);
    controller.socksPort = 12345;
    controller.verificationFinished(ConnectionProbe::Verified, QStringLiteral("192.0.2.1"));
    QCOMPARE(controller.state(), TorController::Connected);
    QCOMPARE(controller.proxyPort(), quint16(12345));
}

void TorControllerTest::httpTunnelIsOptIn()
{
    const TorController::Attempt direct{};
    const auto config = TorController::configuration(direct, "C:/tor state", "C:/tor state/session", true);
    QVERIFY(config.contains("HTTPTunnelPort 127.0.0.1:auto\n"));
    QVERIFY(!TorController::configuration(direct, "C:/tor state", "C:/tor state/session").contains("HTTPTunnelPort"));
    QCOMPARE(TorController::listenerPort("250-net/listeners/httptunnel=\"127.0.0.1:61234\"\r\n250 OK\r\n", true),
             quint16(61234));
}

QTEST_GUILESS_MAIN(TorControllerTest)
#include "TorControllerTest.moc"
