/**
 *  QSFTP - SFTP 用戶端類別（實作檔）
 *  Qt 5.15.2 + libssh2-1.11.1
 *
 *  說明請見 sftp.h 開頭的模組總覽與使用範例
 */

#include "sftp.h"

// =============================================
// 建構 / 解構
// =============================================

QSFTP::QSFTP()
    : m_port(22)                   // 預設 SFTP Port
    , m_useKey(false)              // 預設用帳號密碼驗證，呼叫 setKeyCredentials() 後才會改為 true
    , m_sock(INVALID_SOCKET)       // 尚未建立 Socket
    , m_session(nullptr)           // 尚未建立 SSH session
    , m_sftp(nullptr)              // 尚未初始化 SFTP
{
    // 初始化 libssh2 函式庫（全域只需一次）
    // 參數 0 表示使用預設的加密後端（OpenSSL）
    libssh2_init(0);
}

QSFTP::~QSFTP()
{
    // 確保解構時一定會釋放所有連線資源
    disconnectFromHost();

    // 釋放 libssh2 全域資源
    libssh2_exit();
}

// =============================================
// 公開設定函式
// =============================================

// 設定伺服器位址與 Port，僅記錄參數，實際連線在 connectToHost() 才執行
void QSFTP::setHost(const QString &host, int port)
{
    m_host = host;
    m_port = port;
}

// 設定「帳號密碼」登入資訊，並將驗證方式切回密碼驗證（m_useKey = false）
void QSFTP::setCredentials(const QString &username, const QString &password)
{
    m_username = username;
    m_password = password;
    m_useKey   = false;
}

// 設定「SSH 金鑰」登入資訊，並將驗證方式切為金鑰驗證（m_useKey = true）
// 路徑一律轉成當前作業系統原生格式（Windows 用 \，避免路徑混用 / 造成 libssh2 找不到檔案）
void QSFTP::setKeyCredentials(const QString &username,
                               const QString &privateKeyPath,
                               const QString &publicKeyPath,
                               const QString &passphrase)
{
    m_username       = username;
    m_privateKeyPath = QDir::toNativeSeparators(privateKeyPath);
    m_publicKeyPath  = QDir::toNativeSeparators(publicKeyPath);
    m_passphrase     = passphrase;
    m_useKey         = true;
}

// 取得最後一次操作留下的訊息（成功或失敗皆會更新，非僅限錯誤）
QString QSFTP::lastError(void) const
{
    return m_lastError;
}

// =============================================
// 連線流程（私有步驟，由 connectToHost 依序呼叫）
// =============================================

/**
 * Step1：初始化 Windows Socket API
 * WSAStartup 必須在任何 Socket 操作前呼叫
 * 對應的 WSACleanup 在 disconnectFromHost() 裡呼叫
 */
bool QSFTP::initWinsock(void)
{
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        m_lastError = "WSAStartup 失敗：無法初始化 Windows Socket";
        return false;
    }
    return true;
}

/**
 * Step2：DNS 解析並建立 TCP Socket 連線
 * 使用 getaddrinfo 解析 hostname，支援 IP 或網域名稱
 * 連線成功後 m_sock 會是有效的 Socket handle
 */
bool QSFTP::createSocket(void)
{
    struct addrinfo hints = {}, *res = nullptr;
    hints.ai_family   = AF_INET;       // 使用 IPv4
    hints.ai_socktype = SOCK_STREAM;   // TCP 連線

    // 將 Port 數字轉成字串供 getaddrinfo 使用
    QString portStr = QString::number(m_port);

    // DNS 解析：把 hostname + port 轉成可連線的位址結構
    if (getaddrinfo(m_host.toStdString().c_str(),
                    portStr.toStdString().c_str(),
                    &hints, &res) != 0) {
        m_lastError = "DNS 解析失敗，請確認主機位址：" + m_host;
        return false;
    }

    // 建立 TCP Socket
    m_sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (m_sock == INVALID_SOCKET) {
        m_lastError = "建立 Socket 失敗";
        freeaddrinfo(res);
        return false;
    }

    // 嘗試連線到遠端伺服器
    if (::connect(m_sock, res->ai_addr, (int)res->ai_addrlen) != 0) {
        m_lastError = QString("無法連線到 %1:%2，請確認伺服器是否在線且 Port 已開放")
                      .arg(m_host).arg(m_port);
        freeaddrinfo(res);
        return false;
    }

    freeaddrinfo(res); // 釋放 DNS 查詢結果
    m_lastError = QString("[SFTP] TCP Socket 連線成功：%1:%2").arg(m_host).arg(m_port);
    return true;
}

/**
 * Step3：SSH 協定握手
 * 建立加密通道，交換支援的加密演算法並產生 session key
 * 設定為阻塞模式（blocking = 1），等握手完成才繼續執行
 */
bool QSFTP::handshake(void)
{
    // 建立 SSH session 物件
    m_session = libssh2_session_init();
    if (!m_session) {
        m_lastError = "建立 SSH Session 失敗";
        return false;
    }

    // 設定為阻塞模式，避免 non-blocking 模式下需要自行處理 EAGAIN
    libssh2_session_set_blocking(m_session, 1);

    // 執行 SSH 握手（在已連線的 TCP Socket 上進行）
    if (libssh2_session_handshake(m_session, m_sock) != 0) {
        char *errmsg = nullptr;
        libssh2_session_last_error(m_session, &errmsg, nullptr, 0);
        m_lastError = QString("SSH Handshake 失敗：%1").arg(errmsg);
        return false;
    }

    m_lastError = "[SFTP] SSH Handshake 成功（加密通道已建立）";
    return true;
}

/**
 * Step4：SSH 認證（分派函式）
 * 依 useKey 參數決定走哪一種驗證方式：
 *   true  → authenticateByKey()      金鑰驗證
 *   false → authenticateByPassword() 帳號密碼驗證
 * useKey 由 connectToHost() 傳入 m_useKey，
 * m_useKey 則是呼叫 setCredentials() / setKeyCredentials() 時決定的
 */
bool QSFTP::authenticate(bool useKey)
{
    if (useKey) {
        return authenticateByKey();
    }
    return authenticateByPassword();
}

/**
 * 使用帳號密碼進行 SSH 認證
 * 在已加密的通道上傳送帳號密碼給伺服器驗證
 */
bool QSFTP::authenticateByPassword(void)
{
    int rc = libssh2_userauth_password(
        m_session,
        m_username.toStdString().c_str(),
        m_password.toStdString().c_str()
    );

    if (rc != 0) {
        char *errmsg = nullptr;
        libssh2_session_last_error(m_session, &errmsg, nullptr, 0);
        m_lastError = QString("SSH 認證失敗（帳號密碼錯誤？）：%1").arg(errmsg);
        return false;
    }

    m_lastError = "[SFTP] SSH 認證成功（帳號密碼），使用者：" + m_username;
    return true;
}

/**
 * 使用 SSH 金鑰進行認證
 * 流程：
 *   1) 檢查私鑰路徑是否已設定（必填，公鑰/密碼可留空）
 *   2) 公鑰路徑留空 → 傳 nullptr，讓 libssh2 自行由私鑰檔推導公鑰
 *   3) 私鑰密碼留空 → 傳 nullptr，避免 libssh2 誤判私鑰有加密
 *   4) 呼叫 libssh2_userauth_publickey_fromfile 進行驗證
 */
bool QSFTP::authenticateByKey(void)
{
    // 私鑰路徑是必填項目，沒有就無法進行金鑰驗證
    if (m_privateKeyPath.isEmpty()) {
        m_lastError = "SSH 金鑰認證失敗：未設定私鑰路徑";
        return false;
    }

    // 轉成 std::string 保存生命週期，避免 c_str()/data() 指向暫存物件
    std::string userStr    = m_username.toStdString();
    std::string privKeyStr = m_privateKeyPath.toStdString();
    std::string pubKeyStr  = m_publicKeyPath.toStdString();
    std::string passStr    = m_passphrase.toStdString();

    // 公鑰路徑非空才傳入指標；留空則傳 nullptr（由 libssh2 自行由私鑰推導）
    const char *pubKeyPtr = m_publicKeyPath.isEmpty() ? nullptr : pubKeyStr.c_str();

    // passphrase 為空字串時傳 nullptr，避免 libssh2 誤判私鑰有加密
    const char *passPtr = m_passphrase.isEmpty() ? nullptr : passStr.c_str();

    int rc = libssh2_userauth_publickey_fromfile(
        m_session,
        userStr.c_str(),
        pubKeyPtr,
        privKeyStr.c_str(),
        passPtr
    );

    if (rc != 0) {
        char *errmsg = nullptr;
        libssh2_session_last_error(m_session, &errmsg, nullptr, 0);
        m_lastError = QString("SSH 金鑰認證失敗（rc=%1）：%2\n請檢查金鑰路徑與遠端授權設定。")
                      .arg(rc).arg(errmsg);
        return false;
    }

    m_lastError = "[SFTP] SSH 認證成功（金鑰），使用者：" + m_username;
    return true;
}

/**
 * Step5：初始化 SFTP 子系統
 * SFTP 是建立在已認證的 SSH session 上的子協定
 * 初始化後才能進行檔案上傳、下載等操作
 */
bool QSFTP::initSftp(void)
{
    m_sftp = libssh2_sftp_init(m_session);
    if (!m_sftp) {
        char *errmsg = nullptr;
        libssh2_session_last_error(m_session, &errmsg, nullptr, 0);
        m_lastError = QString("SFTP 子系統初始化失敗：%1").arg(errmsg);
        return false;
    }

    m_lastError = "[SFTP] SFTP 子系統初始化成功，可開始傳輸檔案";
    return true;
}

// =============================================
// 公開連線 / 斷線函式
// =============================================

/**
 * 依序執行五個連線步驟：
 * Winsock → Socket → SSH handshake → 認證（密碼或金鑰） → SFTP 初始化
 * 任何一步失敗就停止並回傳 false，錯誤原因可用 lastError() 取得
 */
bool QSFTP::connectToHost(void)
{
    if (initWinsock()          == false) return false; // Step1
    if (createSocket()         == false) return false; // Step2
    if (handshake()             == false) return false; // Step3
    if (authenticate(m_useKey) == false) return false; // Step4：依 m_useKey 走密碼或金鑰
    if (initSftp()              == false) return false; // Step5

    getRemoteWorkingDirectory(); // 連線成功後順手記錄目前遠端路徑，方便除錯
    return true;
}

/**
 * 依序釋放所有資源（順序不能顛倒）：
 * SFTP → SSH session → TCP Socket → Winsock
 * 使用 nullptr / INVALID_SOCKET 檢查確保不會重複釋放，重複呼叫是安全的
 */
void QSFTP::disconnectFromHost(void)
{
    // 關閉 SFTP 子系統
    if (m_sftp) {
        libssh2_sftp_shutdown(m_sftp);
        m_sftp = nullptr;
    }

    // 關閉 SSH session
    if (m_session) {
        libssh2_session_disconnect(m_session, "正常斷線");
        libssh2_session_free(m_session);
        m_session = nullptr;
    }

    // 關閉 TCP Socket
    if (m_sock != INVALID_SOCKET) {
        closesocket(m_sock);
        m_sock = INVALID_SOCKET;
    }

    // 釋放 Windows Socket API 資源
    WSACleanup();

    m_lastError = "[SFTP] 已斷線，所有資源已釋放";
}

// =============================================
// 檔案傳輸
// =============================================

/**
 * 上傳本機檔案到遠端 SFTP 伺服器
 *
 * 開啟遠端檔案旗標說明：
 *   LIBSSH2_FXF_WRITE  = 寫入模式
 *   LIBSSH2_FXF_CREAT  = 不存在時建立新檔
 *   LIBSSH2_FXF_TRUNC  = 存在時清空舊內容（覆蓋）
 *
 * 權限說明（Unix 風格）：
 *   S_IRUSR / S_IWUSR  = 擁有者可讀寫
 *   S_IRGRP / S_IROTH  = 群組和其他人只可讀
 *
 * 分批上傳說明：
 *   每次讀取 32KB，適合大檔案（避免一次載入整個檔案到記憶體）
 *   libssh2_sftp_write 可能不會一次寫完，所以用 while 迴圈確保全部送出
 */
bool QSFTP::uploadFile(const QString &localPath, const QString &remotePath)
{
    // 開啟本機檔案（唯讀）
    QFile file(localPath);
    if (file.open(QIODevice::ReadOnly) == false) {
        m_lastError = "無法開啟本機檔案，請確認路徑是否正確：" + localPath;
        return false;
    }

    // 在遠端建立（或覆蓋）目標檔案
    LIBSSH2_SFTP_HANDLE *handle = libssh2_sftp_open(
        m_sftp,
        remotePath.toStdString().c_str(),
        LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | LIBSSH2_FXF_TRUNC,
        LIBSSH2_SFTP_S_IRUSR | LIBSSH2_SFTP_S_IWUSR |
        LIBSSH2_SFTP_S_IRGRP | LIBSSH2_SFTP_S_IROTH
    );

    if (!handle) {
        m_lastError = "無法在遠端建立檔案，請確認路徑和權限：" + remotePath;
        return false;
    }

    QByteArray buffer;
    qint64 totalSent = 0;

    // 分批讀取本機檔案並上傳
    while (file.atEnd() == false) {
        buffer = file.read(32768); // 每批讀取 32KB

        const char *ptr = buffer.constData();
        qint64 remaining = buffer.size();

        // 確保這批資料全部送出（libssh2_sftp_write 可能只送出部分）
        while (remaining > 0) {
            ssize_t sent = libssh2_sftp_write(handle, ptr, remaining);
            if (sent < 0) {
                // sent < 0 表示發生錯誤（非 EAGAIN，因為是阻塞模式）
                m_lastError = "上傳過程中發生錯誤，可能是網路中斷";
                libssh2_sftp_close(handle);
                return false;
            }
            ptr       += sent;  // 移動指標到下一段未送出的資料
            remaining -= sent;  // 減少剩餘待送出的長度
            totalSent += sent;  // 累計已送出的總 bytes
        }
    }

    libssh2_sftp_close(handle);
    m_lastError = "[SFTP] 上傳完成：" + localPath
             + "→" + remotePath
             + "，共" + QString::number(totalSent) + "bytes";
    return true;
}

/**
 * 從遠端 SFTP 伺服器下載檔案到本機
 *
 * 開啟遠端檔案旗標：
 *   LIBSSH2_FXF_READ = 唯讀模式
 *
 * 分批下載：每次讀取 32KB 寫入本機檔案
 */
bool QSFTP::downloadFile(const QString &remotePath, const QString &localPath)
{
    // 以唯讀模式開啟遠端檔案
    LIBSSH2_SFTP_HANDLE *handle = libssh2_sftp_open(
        m_sftp,
        remotePath.toStdString().c_str(),
        LIBSSH2_FXF_READ,
        0  // 下載不需要設定權限
    );

    if (!handle) {
        m_lastError = "無法開啟遠端檔案，請確認路徑是否存在：" + remotePath;
        return false;
    }

    // 建立本機目標檔案
    QFile file(localPath);
    if (file.open(QIODevice::WriteOnly) == false) {
        m_lastError = "無法建立本機檔案，請確認路徑是否正確：" + localPath;
        libssh2_sftp_close(handle);
        return false;
    }

    char buffer[32768 + 1] = {0x00};    // 32KB 緩衝區
    ssize_t received    = 0;
    qint64 totalReceived = 0;

    // 持續讀取直到檔案結尾（received == 0）或發生錯誤（received < 0）
    while ((received = libssh2_sftp_read(handle, buffer, sizeof(buffer) - 1)) > 0) {
        file.write(buffer, received);
        totalReceived += received;
    }

    libssh2_sftp_close(handle);
    m_lastError = "[SFTP] 下載完成：" + remotePath
             + "→" + localPath
             + "，共" + QString::number(totalReceived) + "bytes";
    return true;
}

/**
 * 在遠端伺服器建立資料夾
 *
 * 權限說明：
 *   LIBSSH2_SFTP_S_IRWXU = 擁有者可讀寫執行（rwx）
 *   LIBSSH2_SFTP_S_IRGRP  = 群組可讀（r）
 *   LIBSSH2_SFTP_S_IROTH  = 其他人可讀（r）
 *   相當於 Unix 的 chmod 744
 *
 * 注意：如果資料夾已存在，此函式會回傳 false
 *      （需要「已存在視為成功」的行為請改用 makeDirRecursive）
 */
bool QSFTP::makeDirectory(const QString &remotePath)
{
    int rc = libssh2_sftp_mkdir(
        m_sftp,
        remotePath.toStdString().c_str(),
        LIBSSH2_SFTP_S_IRWXU |  // 擁有者：rwx
        LIBSSH2_SFTP_S_IRGRP |  // 群組：r
        LIBSSH2_SFTP_S_IROTH    // 其他：r
    );

    if (rc != 0) {
        // 取得錯誤碼
        unsigned long errCode = libssh2_sftp_last_error(m_sftp);

        // 已存在（FX_FAILURE 或 FX_FILE_ALREADY_EXISTS）→ 視為特定情況回報
        if (errCode == LIBSSH2_FX_FAILURE ||
            errCode == LIBSSH2_FX_FILE_ALREADY_EXISTS) {
            m_lastError = "建立遠端資料夾失敗（已存在）：" + remotePath;
        } else {
            m_lastError = "建立遠端資料夾失敗（錯誤碼：" + QString::number(errCode) + "）：" + remotePath;
        }
        return false;
    }

    m_lastError = "[SFTP] 遠端資料夾建立成功：" + remotePath;
    return true;
}

/**
 * 遞迴建立多層遠端資料夾（類似 mkdir -p）
 * 逐層切割路徑並依序建立，若某層已存在則跳過繼續下一層
 */
bool QSFTP::makeDirRecursive(const QString &remotePath)
{
    QStringList parts = remotePath.split("/", Qt::SkipEmptyParts);
    QString currentPath = "";

    for (int i = 0; i < parts.count(); i++) {
        if (i > 0) {
            currentPath += "/";
        }
        currentPath += parts.at(i);

        // 嘗試建立，已存在不算失敗
        int rc = libssh2_sftp_mkdir(
            m_sftp,
            currentPath.toStdString().c_str(),
            LIBSSH2_SFTP_S_IRWXU |
            LIBSSH2_SFTP_S_IRGRP |
            LIBSSH2_SFTP_S_IROTH
        );

        if (rc != 0) {
            // 取得錯誤碼
            unsigned long errCode = libssh2_sftp_last_error(m_sftp);

            // 已存在（FX_FAILURE 或 FX_FILE_ALREADY_EXISTS）→ 繼續下一層
            if (errCode == LIBSSH2_FX_FAILURE ||
                errCode == LIBSSH2_FX_FILE_ALREADY_EXISTS) {
                continue;
            }

            // 其他錯誤才真的失敗
            m_lastError = QString("[SFTP] 建立遠端資料夾失敗：%1（錯誤碼：%2）")
                          .arg(currentPath)
                          .arg(errCode);
            return false;
        }

        m_lastError = "[SFTP] 建立資料夾：" + currentPath;
    }

    return true;
}

/**
 * 取得 SFTP 連線後的目前工作目錄
 * libssh2 沒有直接的 pwd 函式，改用 realpath 解析 "." 來取得目前路徑
 */
QString QSFTP::getRemoteWorkingDirectory(void)
{
    char path[1024 + 1] = {0x00};

    LIBSSH2_SFTP_HANDLE *handle = libssh2_sftp_opendir(m_sftp, ".");
    if (!handle) {
        m_lastError = "無法開啟遠端目錄";
        return QString();
    }
    libssh2_sftp_closedir(handle);

    // 用 realpath 取得絕對路徑
    if (libssh2_sftp_realpath(m_sftp, ".", path, sizeof(path) - 1) < 0) {
        m_lastError = "無法取得遠端路徑";
        return QString();
    }

    m_lastError = "[SFTP] 目前遠端路徑：" + QString::fromUtf8(path);
    return QString::fromUtf8(path);
}
