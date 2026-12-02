#ifndef TORCONTROLLER_H
#define TORCONTROLLER_H

#include <QList>
#include <QProcess>
#include <QStringList>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QTimer>
#include <memory>
#include "ConnectionProbe.h"

class TorController : public QObject
{
    Q_OBJECT

public:
    enum State { Idle, Connecting, Bootstrapping, Verifying, Connected, Stopping, Error };
    Q_ENUM(State)
    enum Mode { Automatic, BundledBridges, CustomBridges, DirectOnly };
    static constexpr int maxBridgeTextSize = 128 * 1024;

    explicit TorController(QObject *parent = nullptr);
    ~TorController() override;

    State state() const { return currentState; }
    quint16 proxyPort() const { return currentState == Connected ? socksPort : 0; }
    void startTor(Mode mode, const QString &bridges, bool windowsProxy = false, const QString &transport = {});
    void stopTor();
    void recoverSystemProxy();

signals:
    void logUpdated(const QString &log);
    void stateChanged(State state);
    void progressChanged(int percent);
    void verificationChanged(const QString &ip, bool verified);

private:
    friend class TorControllerTest;
    struct Attempt {
        QString transport;
        QStringList bridges;
    };
    enum ControlStep { Waiting, Challenge, Authenticate, Own, ResetOwner, EnableNetwork, Bootstrap, Socks, HttpTunnel, Ready };

    static bool parseBridges(const QString &text, QList<Attempt> &profiles, int &invalidLine);
    static QList<Attempt> bundledProfiles(const QByteArray &json);
    static QByteArray configuration(const Attempt &attempt, const QString &dataPath, const QString &runtimePath,
                                    bool windowsProxy = false);
    static quint16 controlPort(const QByteArray &file);
    static quint16 listenerPort(const QByteArray &reply, bool httpTunnel = false);
    static int bootstrapProgress(const QByteArray &reply);
    static QByteArray safeCookieProof(const QByteArray &reply, const QByteArray &cookie, const QByteArray &nonce);

    void setState(State state);
    void startNext();
    void endAttempt(const QString &reason);
    void processEnded();
    void pollControl();
    void sendControl(ControlStep step, const QByteArray &command);
    void readControl();
    void readStartupDiagnostics();
    void handleControlReply(const QByteArray &reply);
    void verifyConnection();
    void verificationFinished(ConnectionProbe::Result result, const QString &ip);
    void restoreProxy(bool reportError = true);
    bool starting() const { return currentState == Connecting || currentState == Bootstrapping || currentState == Verifying; }

    std::unique_ptr<QTemporaryDir> runtime;
    QProcess process;
    QTcpSocket control;
    QTimer deadline;
    QTimer poll;
    QTimer retry;
    QTimer health;
    ConnectionProbe probe;
    QList<Attempt> attempts;
    QString dataPath;
    QString proxyJournal;
    QByteArray cookie;
    QByteArray nonce;
    QByteArray controlReply;
    QByteArray startupConfig;
    QByteArray diagnosticTail;
    QString startupFailure;
    State currentState = Idle;
    ControlStep controlStep = Waiting;
    quint16 socksPort = 0;
    quint16 httpPort = 0;
    int bootstrap = -1;
    int bootstrapTimeoutMs = 0;
    bool replyPending = false;
    bool ownsProcess = false;
    bool endingAttempt = false;
    bool useWindowsProxy = false;
    bool proxyTransaction = false;
    bool failedSession = false;
};

#endif
