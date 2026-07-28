/**
 *  QSFTP - SFTP 用戶端類別
 *  ==========================================================
 *  開發環境：Qt 5.15.2 + libssh2-1.11.1
 *
 *  功能總覽：
 *    - 連線到遠端 SFTP 伺服器（TCP + SSH handshake）
 *    - 支援兩種登入方式：
 *        1) 帳號密碼驗證   → setCredentials()
 *        2) SSH 金鑰驗證   → setKeyCredentials()
 *      呼叫哪一個函式，就會採用對應的驗證方式（由內部 m_useKey 記錄）
 *    - 檔案上傳 / 下載（分批讀寫，適合大檔案）
 *    - 遠端建立資料夾（單層 / 遞迴多層）
 *    - 查詢目前遠端工作目錄、取得最後一次操作訊息
 *
 *  使用流程範例：
 *    QSFTP sftp;
 *    sftp.setHost("192.168.1.100", 22);
 *    sftp.setCredentials("user", "password");        // 密碼登入
 *    // 或改用金鑰登入：
 *    // sftp.setKeyCredentials("user", "C:/keys/id_rsa", "", "passphrase");
 *    if (sftp.connectToHost()) {
 *        sftp.uploadFile("D:/local.7z", "/remote/local.7z");
 *        sftp.disconnectFromHost();
 *    } else {
 *        qDebug() << sftp.lastError();
 *    }
 *
 *  .pro 專案設定需求：
 *      INCLUDEPATH += $$PWD/libssh2-1.11.1-build-output/include
 *      LIBS += -L$$PWD/libssh2-1.11.1-build-output/lib \
 *              -lssh2
 *      INCLUDEPATH += $$PWD/openssl-1.1.1w-build-output/include
 *      LIBS += -L$$PWD/openssl-1.1.1w-build-output/lib \
 *              -lssl \
 *              -lcrypto \
 *              -lws2_32 \
 *              -lz
 *
 *  執行緒安全性：
 *      本類別未做任何鎖保護，不可在多執行緒間共用同一個 QSFTP 實例。
 * ==========================================================
 */

#ifndef QSFTP_H
#define QSFTP_H

#include <QFile>
#include <QDebug>
#include <QString>
#include <QByteArray>
#include <QDir>
#include <winsock2.h>      // Windows Socket API（WSAStartup / socket / connect）
#include <ws2tcpip.h>      // getaddrinfo 等 DNS 解析相關函式
#include <libssh2.h>       // SSH session 建立 / handshake / 認證
#include <libssh2_sftp.h>  // SFTP 子協定操作（上傳、下載、建立資料夾）

class QSFTP
{
public:
    /**
     * @brief 建構子
     *        初始化 libssh2 函式庫（全域只需初始化一次，交由此類別管理生命週期）
     */
    QSFTP();

    /**
     * @brief 解構子
     *        自動呼叫 disconnectFromHost() 釋放連線資源，並釋放 libssh2 全域資源
     */
    ~QSFTP();

    // =========================================================
    // 連線設定（呼叫 connectToHost() 前必須先設定）
    // =========================================================

    /**
     * @brief 設定伺服器位址與 Port
     *        僅記錄參數，不會立即連線；實際連線動作在 connectToHost() 才執行
     * @param host  伺服器 IP 或網域名稱（例如 "192.168.1.100"）
     * @param port  SFTP Port，預設 22
     */
    void setHost(const QString &host, int port = 22);

    /**
     * @brief 設定「帳號密碼」登入資訊
     *        呼叫後會將驗證方式切換為密碼驗證（m_useKey = false）
     *        若先前呼叫過 setKeyCredentials()，再呼叫本函式會覆蓋回密碼驗證模式
     * @param username  SFTP 帳號
     * @param password  SFTP 密碼
     */
    void setCredentials(const QString &username, const QString &password);

    /**
     * @brief 設定「SSH 金鑰」登入資訊
     *        呼叫後會將驗證方式切換為金鑰驗證（m_useKey = true）
     *        若先前呼叫過 setCredentials()，再呼叫本函式會覆蓋回金鑰驗證模式
     *        路徑會自動轉換成當前作業系統原生分隔符號（QDir::toNativeSeparators），
     *        避免 Windows 上因為使用 "/" 而讓 libssh2 找不到檔案
     * @param username        SFTP 帳號
     * @param privateKeyPath  私鑰檔案完整路徑（必填）
     * @param publicKeyPath   公鑰檔案完整路徑（可留空字串，libssh2 會嘗試由私鑰自行推導）
     * @param passphrase      私鑰密碼（若私鑰未加密，傳空字串即可）
     */
    void setKeyCredentials(const QString &username,
                            const QString &privateKeyPath,
                            const QString &publicKeyPath,
                            const QString &passphrase);

    // =========================================================
    // 連線 / 斷線
    // =========================================================

    /**
     * @brief 連線到 SFTP 伺服器
     *        依序執行：
     *          Step1 Winsock 初始化
     *          Step2 TCP Socket 連線
     *          Step3 SSH handshake（建立加密通道）
     *          Step4 SSH 認證（依 m_useKey 決定用密碼或金鑰）
     *          Step5 SFTP 子系統初始化
     *        任一步驟失敗會立即中止並回傳 false，可用 lastError() 查詢原因
     * @return true = 連線成功，false = 失敗
     */
    bool connectToHost(void);

    /**
     * @brief 中斷連線並釋放所有資源
     *        依序釋放：SFTP 子系統 → SSH session → TCP Socket → Winsock
     *        重複呼叫是安全的（內部有 nullptr 檢查，不會重複釋放）
     */
    void disconnectFromHost(void);

    // =========================================================
    // 檔案 / 目錄操作（需在 connectToHost() 成功後呼叫）
    // =========================================================

    /**
     * @brief 上傳本機檔案到遠端 SFTP 伺服器
     *        每次讀取 32KB 分批上傳，避免大檔案一次佔用過多記憶體
     *        遠端目標檔案若已存在會被覆蓋（LIBSSH2_FXF_TRUNC）
     * @param localPath   本機檔案完整路徑（例如 "D:/Backup/cr_t02prod.7z"）
     * @param remotePath  遠端目標路徑（例如 "/backup/八德/cr_t02prod.7z"）
     * @return true = 上傳成功，false = 失敗（可用 lastError() 查原因）
     */
    bool uploadFile(const QString &localPath, const QString &remotePath);

    /**
     * @brief 從遠端 SFTP 伺服器下載檔案到本機
     *        每次讀取 32KB 分批寫入本機檔案
     * @param remotePath  遠端來源路徑（例如 "/backup/八德/cr_t02prod.7z"）
     * @param localPath   本機儲存路徑（例如 "D:/Restore/cr_t02prod.7z"）
     * @return true = 下載成功，false = 失敗（可用 lastError() 查原因）
     */
    bool downloadFile(const QString &remotePath, const QString &localPath);

    /**
     * @brief 在遠端伺服器建立單層資料夾
     *        權限設定為：擁有者可讀寫執行（rwx），群組/其他人只可讀（r）
     * @param remotePath  遠端資料夾路徑（例如 "/backup/八德"）
     * @return true = 建立成功，false = 失敗（資料夾已存在時也會回傳 false，
     *              請改用 makeDirRecursive() 若不希望已存在視為失敗）
     */
    bool makeDirectory(const QString &remotePath);

    /**
     * @brief 遞迴建立多層遠端資料夾（行為類似 shell 的 mkdir -p）
     *        會逐層檢查並建立，若某層已存在則視為成功並繼續下一層
     * @param remotePath 遠端路徑，例如 "/home/user/a/b/c"
     * @return true = 全部建立成功或已存在，false = 中途發生非「已存在」的錯誤
     */
    bool makeDirRecursive(const QString &remotePath);

    /**
     * @brief 取得 SFTP 連線後的目前工作目錄（遠端 realpath("."))
     * @return 遠端絕對路徑字串，失敗時回傳空字串
     */
    QString getRemoteWorkingDirectory(void);

    // =========================================================
    // 狀態查詢
    // =========================================================

    /**
     * @brief 取得最後一次操作留下的訊息
     *        注意：不是只有失敗才更新，成功的步驟也會寫入說明性訊息，
     *        方便呼叫端做記錄／除錯（可另外用回傳值 true/false 判斷成敗）
     * @return 訊息字串
     */
    QString lastError(void) const;

private:
    // =========================================================
    // 連線設定
    // =========================================================
    QString     m_host;      // 伺服器 IP 或網域
    int         m_port;      // SFTP Port（預設 22）
    QString     m_lastError; // 最後一次操作的說明／錯誤訊息

    // =========================================================
    // 帳號密碼驗證用
    // =========================================================
    QString     m_username;  // 登入帳號（密碼驗證、金鑰驗證共用）
    QString     m_password;  // 登入密碼（僅密碼驗證使用）

    // =========================================================
    // 金鑰驗證用
    // =========================================================
    QString     m_privateKeyPath; // 私鑰檔案路徑（金鑰驗證必填）
    QString     m_publicKeyPath;  // 公鑰檔案路徑（金鑰驗證可留空，由私鑰推導）
    QString     m_passphrase;     // 私鑰密碼（私鑰未加密則為空字串）

    // =========================================================
    // 驗證方式切換旗標
    // =========================================================
    bool        m_useKey;    // true = 使用金鑰驗證，false = 使用帳號密碼驗證
                             // 由最後一次呼叫 setCredentials() 或 setKeyCredentials() 決定

    // =========================================================
    // libssh2 / Winsock 底層物件
    // =========================================================
    SOCKET              m_sock;     // Windows TCP Socket
    LIBSSH2_SESSION    *m_session;  // SSH 連線 session（含加密通道）
    LIBSSH2_SFTP       *m_sftp;     // SFTP 子系統（建立在 SSH session 之上）

    // =========================================================
    // 私有初始化步驟（由 connectToHost() 依序呼叫，外部不可直接使用）
    // =========================================================

    /**
     * @brief Step1：初始化 Windows Socket API（WSAStartup）
     *        每次連線前必須呼叫，disconnectFromHost() 會對應呼叫 WSACleanup
     */
    bool initWinsock(void);

    /**
     * @brief Step2：解析 DNS 並建立 TCP Socket 連線到伺服器
     *        使用 getaddrinfo，目前僅支援 IPv4（hints.ai_family = AF_INET）
     */
    bool createSocket(void);

    /**
     * @brief Step3：執行 SSH 協定握手（交換加密演算法、產生 session key）
     *        設定為阻塞模式（blocking），等待握手完成才會繼續往下執行
     */
    bool handshake(void);

    /**
     * @brief Step4：執行 SSH 認證（分派函式）
     *        依 useKey 參數決定呼叫 authenticateByKey() 或 authenticateByPassword()
     *        參數固定由 connectToHost() 傳入 m_useKey，呼叫端無法直接指定
     * @param useKey  true = 金鑰驗證，false = 帳號密碼驗證
     * @return true = 認證成功，false = 失敗（可用 lastError() 查原因）
     */
    bool authenticate(bool useKey);

    /**
     * @brief 使用帳號密碼進行 SSH 認證
     *        內部呼叫 libssh2_userauth_password()
     *        僅在 authenticate(false) 時被呼叫
     */
    bool authenticateByPassword(void);

    /**
     * @brief 使用 SSH 金鑰進行認證
     *        內部呼叫 libssh2_userauth_publickey_fromfile()
     *        僅在 authenticate(true) 時被呼叫
     *        會先檢查 m_privateKeyPath 是否為空，避免傳入無效路徑給 libssh2
     *        m_publicKeyPath / m_passphrase 若為空字串，會轉成 nullptr 傳入
     *        （nullptr 代表：公鑰由 libssh2 自行由私鑰推導；私鑰未加密）
     */
    bool authenticateByKey(void);

    /**
     * @brief Step5：在已認證的 SSH session 上初始化 SFTP 子系統
     *        必須在 authenticate() 成功後才能呼叫
     */
    bool initSftp(void);

    /**
     * @brief 釋放所有連線資源（由 disconnectFromHost() 呼叫）
     *        目前實作與 disconnectFromHost() 合併，保留此宣告以利未來擴充
     */
    void cleanup(void);
};

#endif // QSFTP_H
