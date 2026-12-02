#include "MainWindow.h"

#include <QApplication>
#include <QDir>
#include <QLockFile>
#include <QMessageBox>
#include <QSslSocket>
#include <QStandardPaths>

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("Tor_Link"));
    const QString data = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    if (data.isEmpty() || !QDir().mkpath(data)) {
        QMessageBox::critical(nullptr, QObject::tr("Tor Link"), QObject::tr("Unable to create the app data directory."));
        return 1;
    }
    QLockFile lock(QDir(data).filePath("instance.lock"));
    lock.setStaleLockTime(0);
    if (!lock.tryLock(0)) {
        QMessageBox::warning(nullptr, QObject::tr("Tor Link"),
                             QObject::tr("Another Tor Link session is running or the app data is locked."));
        return 1;
    }
    if (QSslSocket::availableBackends().contains(QStringLiteral("schannel")))
        QSslSocket::setActiveBackend(QStringLiteral("schannel"));
    MainWindow window;
    window.show();
    return app.exec();
}
