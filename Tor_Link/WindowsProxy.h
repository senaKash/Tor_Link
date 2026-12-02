#pragma once

#include <QString>

class WindowsProxy
{
public:
    static bool apply(const QString &journal, quint16 port, QString &error);
    static bool restore(const QString &journal, QString &error);
    static bool isApplied(const QString &journal);

private:
    friend class TorControllerTest;
    struct Settings {
        quint32 flags = 0;
        QString server;
        QString bypass;
        QString pac;
        bool operator==(const Settings &other) const;
    };
    enum Recovery { RestoreOriginal, AlreadyRestored, PreserveChanges };
    static Recovery recovery(const Settings &current, const Settings &original, const Settings &applied);
    static bool readSettings(Settings &settings);
    static bool writeSettings(const Settings &settings);
    static bool readJournal(const QString &path, Settings &original, Settings &applied);
};
