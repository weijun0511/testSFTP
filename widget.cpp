#include "widget.h"
#include "ui_widget.h"

Widget::Widget(QWidget *parent)
    : QWidget(parent)
    , ui(new Ui::Widget)
{
    ui->setupUi(this);
}

Widget::~Widget()
{
    delete ui;
}

void Widget::on_pushButton_UPLOAD_clicked()
{
    ui->textEdit_RESULT->setText("");
    // =============================================
    // Step 1：設定連線資訊
    // =============================================
    QSFTP sftp;
    sftp.setHost(ui->lineEdit_SFTP_IP->text(), ui->lineEdit_SFTP_Port->text().toInt()); // SFTP 伺服器 IP 和 Port
    //sftp.setCredentials(ui->lineEdit_SFTP_ID->text(), ui->lineEdit_SFTP_PW->text());    // SFTP 登入帳號密碼
    sftp.setKeyCredentials(ui->lineEdit_SFTP_ID->text(), "C:\\Users\\05684\\.ssh\\id_rsa_sftp", "", "");

    // =============================================
    // Step 2：連線到 SFTP 伺服器
    // 依序執行：Winsock → Socket → SSH handshake → 認證 → SFTP 初始化
    // =============================================
    if (sftp.connectToHost() == false) {
        ui->textEdit_RESULT->append(sftp.lastError());
        return;
    }
    ui->textEdit_RESULT->append("[OK] 連線成功：" + sftp.lastError());

    // =============================================
    // Step 3：建立遠端備份資料夾
    // 如果資料夾已存在，makeDirectory 會回傳 false
    // 但不影響後續上傳，不需要強制中斷
    // =============================================
    if (sftp.makeDirRecursive(ui->lineEdit_SFTP_PATH->text()) == false) {
        ui->textEdit_RESULT->append("[INFO] 資料夾已存在或建立失敗（不影響上傳）：" + sftp.lastError());
    }

    // =============================================
    // Step 4：上傳備份檔案
    // =============================================
    bool ok = sftp.uploadFile(
        ui->lineEdit_PC_FN->text(), // 本機備份檔路徑
        ui->lineEdit_SFTP_PATH->text() + ui->lineEdit_SFTP_FN->text()   // 遠端目標路徑
    );
    if (ok) {
        ui->textEdit_RESULT->append("[OK] 上傳成功：" + sftp.lastError());
    } else {
        ui->textEdit_RESULT->append("[ERROR] 上傳失敗：" + sftp.lastError());
    }

    // =============================================
    // Step 5：斷線並釋放資源
    // =============================================
    sftp.disconnectFromHost();
}

void Widget::on_pushButton_DOWNLOAD_clicked()
{
    ui->textEdit_RESULT->setText("");
    // =============================================
    // Step 1：設定連線資訊
    // =============================================
    QSFTP sftp;
    sftp.setHost(ui->lineEdit_SFTP_IP->text(), ui->lineEdit_SFTP_Port->text().toInt()); // SFTP 伺服器 IP 和 Port
    //sftp.setCredentials(ui->lineEdit_SFTP_ID->text(), ui->lineEdit_SFTP_PW->text());    // SFTP 登入帳號密碼
    sftp.setKeyCredentials(ui->lineEdit_SFTP_ID->text(), "C:\\Users\\05684\\.ssh\\id_rsa_sftp", "", "");

    // =============================================
    // Step 2：連線到 SFTP 伺服器
    // 依序執行：Winsock → Socket → SSH handshake → 認證 → SFTP 初始化
    // =============================================
    if (sftp.connectToHost() == false) {
        ui->textEdit_RESULT->append(sftp.lastError());
        return;
    }
    ui->textEdit_RESULT->append("[OK] 連線成功：" + sftp.lastError());

    // =============================================
    // Step 3：下載備份檔案
    // =============================================
    bool ok = sftp.downloadFile(
        ui->lineEdit_SFTP_PATH->text() + ui->lineEdit_SFTP_FN->text(),  // 遠端目標路徑
        ui->lineEdit_PC_FN->text()  // 本機備份檔路徑
    );
    if (ok) {
        ui->textEdit_RESULT->append("[OK] 下載成功：" + sftp.lastError());
    } else {
        ui->textEdit_RESULT->append("[ERROR] 下載失敗：" + sftp.lastError());
    }

    // =============================================
    // Step 4：斷線並釋放資源
    // =============================================
    sftp.disconnectFromHost();
}

