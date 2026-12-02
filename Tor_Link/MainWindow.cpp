#include "MainWindow.h"
#include "ui_MainWindow.h"

#include <QFile>
#include <QFileDialog>
#include <QDir>
#include <QStandardPaths>
#include <QStringDecoder>

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
    , torController(new TorController(this))
    , preferences(QDir(QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation))
                      .filePath("preferences.ini"), QSettings::IniFormat)
{
    ui->setupUi(this);
    ui->comboBox_mode->addItem(tr("Automatic (direct Tor, then bundled bridges)"), TorController::Automatic);
    ui->comboBox_mode->addItem(tr("Bundled bridges only"), TorController::BundledBridges);
    ui->comboBox_mode->addItem(tr("Custom bridges only"), TorController::CustomBridges);
    ui->comboBox_mode->addItem(tr("Direct Tor only"), TorController::DirectOnly);
    ui->comboBox_transport->addItem(tr("Any bundled transport"), QString{});
    for (const QString &transport : {QStringLiteral("obfs4"), QStringLiteral("snowflake"),
                                     QStringLiteral("webtunnel"), QStringLiteral("meek_lite")})
        ui->comboBox_transport->addItem(transport, transport);
    ui->comboBox_proxy->addItem(tr("Local SOCKS5"));
    ui->comboBox_proxy->addItem(tr("Windows proxy (HTTPS)"));
    ui->textEdit_log->setMaximumBlockCount(200);
    ui->textEdit_log->hide();

    const int mode = preferences.value("connectionMode", 0).toInt();
    if (mode >= 0 && mode < ui->comboBox_mode->count())
        ui->comboBox_mode->setCurrentIndex(mode);
    const int transport = ui->comboBox_transport->findData(preferences.value("bundledTransport", QString{}));
    if (transport >= 0)
        ui->comboBox_transport->setCurrentIndex(transport);

    connect(ui->pushButton_connect, &QPushButton::clicked, this, &MainWindow::onConnectButtonClicked);
    connect(ui->pushButton_import, &QPushButton::clicked, this, &MainWindow::importBridges);
    connect(ui->comboBox_mode, &QComboBox::currentIndexChanged, this, &MainWindow::updateBridgeControls);
    connect(ui->comboBox_proxy, &QComboBox::currentIndexChanged, this, &MainWindow::updateProxyHelp);
    connect(ui->pushButton_diagnostics, &QPushButton::toggled, ui->textEdit_log, &QWidget::setVisible);
    connect(torController, &TorController::logUpdated, this, &MainWindow::onTorLogUpdated);
    connect(torController, &TorController::stateChanged, this, &MainWindow::onTorStateChanged);
    connect(torController, &TorController::progressChanged, this, [this](int percent) {
        ui->progressBar->setRange(0, percent < 0 ? 0 : 100);
        if (percent >= 0)
            ui->progressBar->setValue(percent);
    });
    connect(torController, &TorController::verificationChanged, this, [this](const QString &ip, bool verified) {
        if (torController->state() == TorController::Connected)
            ui->label_torstatus->setText(verified ? tr("Connected") : tr("Connected · HTTPS check failed"));
        ui->label_exit->setText(!verified ? tr("Latest HTTPS check failed")
                              : ip.isEmpty() ? tr("HTTPS verified. Exit IP unavailable.")
                                             : tr("Tor exit IP: %1").arg(ip));
    });
    onTorStateChanged(TorController::Idle);
    updateProxyHelp();
    torController->recoverSystemProxy();
}

MainWindow::~MainWindow()
{
    delete ui;
}

void MainWindow::onConnectButtonClicked()
{
    if (torController->state() == TorController::Idle || torController->state() == TorController::Error) {
        const auto mode = static_cast<TorController::Mode>(ui->comboBox_mode->currentData().toInt());
        preferences.setValue("connectionMode", int(mode));
        preferences.setValue("bundledTransport", ui->comboBox_transport->currentData());
        torController->startTor(mode, mode == TorController::CustomBridges
                                      ? ui->plainTextEdit_bridges->toPlainText() : QString{},
                                ui->comboBox_proxy->currentIndex() == 1,
                                ui->comboBox_transport->currentData().toString());
    } else {
        torController->stopTor();
    }
}

void MainWindow::onTorLogUpdated(const QString &log)
{
    ui->textEdit_log->appendPlainText(log);
    ui->label_detail->setText(log);
}

void MainWindow::onTorStateChanged(TorController::State state)
{
    const bool inactive = state == TorController::Idle || state == TorController::Error;
    ui->comboBox_mode->setEnabled(inactive);
    ui->comboBox_proxy->setEnabled(inactive);
    ui->pushButton_connect->setEnabled(state != TorController::Stopping);
    ui->lineEdit_proxy->clear();
    if (state != TorController::Connected)
        ui->label_exit->clear();
    if (inactive) {
        ui->progressBar->setRange(0, 100);
        ui->progressBar->setValue(0);
    }
    updateBridgeControls();

    switch (state) {
    case TorController::Idle:
        ui->label_torstatus->setText(tr("Disconnected"));
        ui->pushButton_connect->setText(tr("Connect to Tor"));
        break;
    case TorController::Error:
        ui->label_torstatus->setText(tr("Connection failed"));
        ui->pushButton_connect->setText(tr("Retry"));
        break;
    case TorController::Connecting:
        ui->label_torstatus->setText(tr("Connecting"));
        ui->pushButton_connect->setText(tr("Cancel"));
        break;
    case TorController::Bootstrapping:
        ui->label_torstatus->setText(tr("Connecting to the Tor network"));
        ui->pushButton_connect->setText(tr("Cancel"));
        break;
    case TorController::Verifying:
        ui->label_torstatus->setText(tr("Verifying HTTPS through Tor"));
        ui->pushButton_connect->setText(tr("Cancel"));
        break;
    case TorController::Connected:
        ui->label_torstatus->setText(tr("Connected"));
        if (ui->comboBox_proxy->currentIndex() == 0)
            ui->lineEdit_proxy->setText(QStringLiteral("127.0.0.1:%1").arg(torController->proxyPort()));
        ui->pushButton_connect->setText(tr("Disconnect"));
        break;
    case TorController::Stopping:
        ui->label_torstatus->setText(tr("Disconnecting"));
        break;
    }
}

void MainWindow::updateBridgeControls()
{
    const bool custom = ui->comboBox_mode->currentData().toInt() == TorController::CustomBridges;
    const bool editable = torController->state() == TorController::Idle || torController->state() == TorController::Error;
    const bool bundled = ui->comboBox_mode->currentData().toInt() == TorController::BundledBridges;
    ui->comboBox_transport->setVisible(bundled);
    ui->comboBox_transport->setEnabled(editable);
    ui->plainTextEdit_bridges->setVisible(custom);
    ui->plainTextEdit_bridges->setReadOnly(!editable);
    ui->pushButton_import->setVisible(custom);
    ui->pushButton_import->setEnabled(editable);
}

void MainWindow::updateProxyHelp()
{
    ui->lineEdit_proxy->setVisible(ui->comboBox_proxy->currentIndex() == 0);
    ui->label_proxy_help->setText(ui->comboBox_proxy->currentIndex() == 1
        ? tr("Only compatible apps using the Windows HTTPS proxy are covered. Other traffic may connect directly.")
        : tr("Set SOCKS5 and proxy DNS in each app you want to route through Tor."));
}

void MainWindow::importBridges()
{
    const QString path = QFileDialog::getOpenFileName(this, tr("Import bridges"));
    if (path.isEmpty())
        return;

    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        onTorLogUpdated(tr("Unable to open the bridge file."));
        return;
    }
    const QByteArray contents = file.read(TorController::maxBridgeTextSize + 1);
    if (file.error() != QFileDevice::NoError) {
        onTorLogUpdated(tr("Unable to read the bridge file."));
        return;
    }
    if (contents.size() > TorController::maxBridgeTextSize) {
        onTorLogUpdated(tr("The bridge file is too large."));
        return;
    }
    QStringDecoder decode(QStringDecoder::Utf8);
    const QString bridges = decode(contents);
    if (decode.hasError()) {
        onTorLogUpdated(tr("The bridge file must be UTF-8."));
        return;
    }
    ui->plainTextEdit_bridges->setPlainText(bridges);
}
