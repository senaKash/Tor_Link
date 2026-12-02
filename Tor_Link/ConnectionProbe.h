#pragma once

#include <QNetworkAccessManager>
#include <QTimer>

class QNetworkReply;

class ConnectionProbe : public QObject
{
    Q_OBJECT

public:
    enum Result { Verified, Unavailable, NotTor };
    explicit ConnectionProbe(QObject *parent = nullptr);
    void start(quint16 port, bool httpTunnel);
    void cancel();

signals:
    void finished(Result result, const QString &ip);

private:
    friend class TorControllerTest;
    static Result parseTorCheck(const QByteArray &body, QString &ip);
    void request(bool fallback);

    QNetworkAccessManager network;
    QTimer timeout;
    QNetworkReply *reply = nullptr;
    QByteArray body;
};
