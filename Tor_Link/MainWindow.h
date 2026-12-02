#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QSettings>
#include "TorController.h"

namespace Ui { class MainWindow; }

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

private:
    void onConnectButtonClicked();
    void onTorLogUpdated(const QString &log);
    void onTorStateChanged(TorController::State state);
    void importBridges();
    void updateBridgeControls();
    void updateProxyHelp();

    Ui::MainWindow *ui;
    TorController *torController;
    QSettings preferences;
};

#endif
