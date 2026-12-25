#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shlobj.h>
#include <wincrypt.h>
#include <winhttp.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <cwctype>
#include <fstream>
#include <sstream>

#include "backend.h"
#include "process_manager.h"
#include "webview_host.h"

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "winhttp.lib")

// Use the same epoch for process creation and log receipt, including across midnight.
static uint64_t FileTimeToUnixMs(ULONGLONG ticks) {
    constexpr ULONGLONG epoch = 116444736000000000ULL;
    return ticks > epoch ? (ticks - epoch) / 10000ULL : 0;
}

static std::string CurrentTimeHMS() {
    std::time_t now = std::time(nullptr);
    std::tm tmNow = {};
    localtime_s(&tmNow, &now);
    char buf[16];
    snprintf(buf, sizeof(buf), "%02d:%02d:%02d", tmNow.tm_hour, tmNow.tm_min, tmNow.tm_sec);
    return buf;
}

static std::string GenerateShortId(const char* prefix) {
    static std::atomic<uint32_t> seq{ 1 };
    char buf[64];
    snprintf(buf, sizeof(buf), "%s_%llu_%u", prefix, (unsigned long long)GetTickCount64(), seq.fetch_add(1));
    return buf;
}

static std::string ToLowerAscii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return (char)std::tolower(c); });
    return s;
}

// Case-insensitive (Unicode-aware) path key with unified separators.
static std::wstring NormalizePathKey(std::wstring p) {
    std::replace(p.begin(), p.end(), L'/', L'\\');
    if (!p.empty()) CharLowerBuffW(&p[0], (DWORD)p.size());
    return p;
}

static std::wstring NormalizePathKeyUtf8(const std::string& utf8Path) {
    return NormalizePathKey(Utf8ToWide(utf8Path));
}

// Destructive operations (terminate / inject) must match the full image path.
// Processes whose path cannot be read are never matched by name alone.
static bool ProcessMatchesPath(const RunningProcessItem& p, const std::wstring& targetKey) {
    return !targetKey.empty() && !p.fullPath.empty() && NormalizePathKey(p.fullPath) == targetKey;
}

Backend::Backend() {
    WSADATA wsa = {};
    WSAStartup(MAKEWORD(2, 2), &wsa);

    // Pre-seed 60 empty throughput slots so chart starts aligned
    for (int i = 0; i < 60; ++i) {
        m_throughput.push_back(ThroughputPoint{ "", 0, 0 });
    }
    LoadConfig();
}

Backend::~Backend() {
    Stop();  // clears m_running so background loops stop at their next check
    {
        // G-06: wait for detached workers (auto latency checks) to finish.
        // Bounded so a stuck network call cannot hang application exit.
        std::unique_lock<std::mutex> lk(m_bgMutex);
        m_bgCv.wait_for(lk, std::chrono::seconds(10), [this] { return m_bgTasks == 0; });
    }
    WSACleanup();
}

void Backend::SetNotifyCallback(std::function<void(const std::string&, const json&)> cb) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_notifyCb = std::move(cb);
}

static bool QueryWindowsAutoStart(std::wstring& outValue) {
    outValue.clear();
    HKEY hKey = NULL;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, KEY_QUERY_VALUE, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    wchar_t buf[2048] = {};
    DWORD type = 0;
    DWORD cb = sizeof(buf) - sizeof(wchar_t);
    LSTATUS st = RegQueryValueExW(hKey, L"GhostProxifier", NULL, &type, (LPBYTE)buf, &cb);
    RegCloseKey(hKey);
    if (st != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) return false;
    outValue = buf;
    return !outValue.empty();
}

static bool SetWindowsAutoStart(bool enable, std::string& outErr) {
    HKEY hKey = NULL;
    LSTATUS st = RegCreateKeyExW(
        HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        0, NULL, REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, NULL, &hKey, NULL);
    if (st != ERROR_SUCCESS || !hKey) {
        outErr = "打开 Windows 启动注册表项失败 (error " + std::to_string(st) + ")";
        return false;
    }
    if (enable) {
        wchar_t exeBuf[MAX_PATH] = {};
        DWORD len = GetModuleFileNameW(NULL, exeBuf, MAX_PATH);
        if (len == 0 || len >= MAX_PATH) {
            RegCloseKey(hKey);
            outErr = "获取当前可执行文件路径失败";
            return false;
        }
        std::wstring cmd = L"\"" + std::wstring(exeBuf, len) + L"\" --autostart --minimized";
        DWORD cb = (DWORD)((cmd.size() + 1) * sizeof(wchar_t));
        st = RegSetValueExW(hKey, L"GhostProxifier", 0, REG_SZ, (const BYTE*)cmd.c_str(), cb);
        RegCloseKey(hKey);
        if (st != ERROR_SUCCESS) {
            outErr = "写入开机启动注册表失败 (error " + std::to_string(st) + ")";
            return false;
        }
        return true;
    }
    st = RegDeleteValueW(hKey, L"GhostProxifier");
    RegCloseKey(hKey);
    if (st != ERROR_SUCCESS && st != ERROR_FILE_NOT_FOUND) {
        outErr = "删除开机启动注册表项失败 (error " + std::to_string(st) + ")";
        return false;
    }
    return true;
}

bool Backend::MinimizeToTray() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_settings.minimizeToTray;
}

void Backend::EnsureDefaultConfig() {
    if (m_upstreams.empty()) {
        m_upstreams = {
            {"clash", "Clash Verge Rev", "Mixed", "127.0.0.1:7897", "", "", false, true, true, -1, ""},
            {"v2rayn", "v2rayN", "Mixed", "127.0.0.1:10807", "", "", false, false, true, -1, ""},
            {"nekobox", "NekoBox", "SOCKS5", "127.0.0.1:2080", "", "", false, false, true, -1, ""},
            {"clashwin", "Clash for Windows", "Mixed", "127.0.0.1:7890", "", "", false, false, true, -1, ""},
        };
    } else {
        bool anyActive = false;
        for (const auto& u : m_upstreams) {
            if (u.active) { anyActive = true; break; }
        }
        if (!anyActive) {
            m_upstreams.front().active = true;
        }
    }
}

static std::wstring GetGuiUserDataDirectory() {
    wchar_t localAppData[MAX_PATH] = {};
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, NULL, SHGFP_TYPE_CURRENT, localAppData))) {
        std::wstring dir = std::wstring(localAppData) + L"\\GhostProxifierGUI\\";
        SHCreateDirectoryExW(NULL, dir.c_str(), NULL);
        return dir;
    }
    return GetExeDirectory();
}

static std::wstring GetUserConfigPath() {
    return GetGuiUserDataDirectory() + L"config.json";
}

static std::vector<std::string> ParseRuleArrayOrString(const json& o, const char* key) {
    std::vector<std::string> out;
    auto pushTrimmed = [&](std::string s) {
        while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) s.erase(s.begin());
        while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) s.pop_back();
        if (!s.empty()) out.push_back(std::move(s));
    };
    auto it = o.find(key);
    if (it == o.end()) return out;
    if (it->is_array()) {
        for (const auto& el : *it) {
            if (el.is_string()) pushTrimmed(el.get<std::string>());
        }
    } else if (it->is_string()) {
        std::string raw = it->get<std::string>();
        std::string cur;
        for (char ch : raw) {
            if (ch == ',' || ch == ';' || ch == '\n' || ch == '\r') { pushTrimmed(cur); cur.clear(); }
            else cur.push_back(ch);
        }
        pushTrimmed(cur);
    }
    return out;
}

static std::string JoinRulesCsv(const std::vector<std::string>& list) {
    std::string out;
    for (size_t i = 0; i < list.size(); ++i) {
        if (i > 0) out.push_back(',');
        out += list[i];
    }
    return out;
}

static std::string Base64EncodeRaw(const unsigned char* data, size_t len) {
    static const char kTbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        unsigned int b = ((unsigned int)data[i]) << 16;
        if (i + 1 < len) b |= ((unsigned int)data[i + 1]) << 8;
        if (i + 2 < len) b |= ((unsigned int)data[i + 2]);
        out.push_back(kTbl[(b >> 18) & 0x3F]);
        out.push_back(kTbl[(b >> 12) & 0x3F]);
        out.push_back((i + 1 < len) ? kTbl[(b >> 6) & 0x3F] : '=');
        out.push_back((i + 2 < len) ? kTbl[b & 0x3F] : '=');
    }
    return out;
}

static std::vector<unsigned char> Base64DecodeRaw(const std::string& in) {
    std::vector<int> T(256, -1);
    static const char kTbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (int i = 0; i < 64; ++i) T[(unsigned char)kTbl[i]] = i;
    std::vector<unsigned char> out;
    int val = 0, valb = -8;
    for (unsigned char c : in) {
        if (c == '=') break;
        if (T[c] == -1) continue;
        val = (val << 6) + T[c];
        valb += 6;
        if (valb >= 0) {
            out.push_back((unsigned char)((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return out;
}

static std::string DpapiEncryptPassword(const std::string& plain) {
    if (plain.empty()) return "";
    DATA_BLOB inBlob = {};
    inBlob.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(plain.data()));
    inBlob.cbData = (DWORD)plain.size();
    DATA_BLOB outBlob = {};
    if (!CryptProtectData(&inBlob, L"GhostProxifierUpstreamPass", NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
        return plain;
    }
    std::string encoded = "dpapi:v1:" + Base64EncodeRaw(outBlob.pbData, outBlob.cbData);
    LocalFree(outBlob.pbData);
    return encoded;
}

static std::string DpapiDecryptPassword(const std::string& stored, bool& outWasLegacyPlain) {
    outWasLegacyPlain = false;
    if (stored.empty()) return "";
    const std::string prefix = "dpapi:v1:";
    if (stored.rfind(prefix, 0) != 0) {
        outWasLegacyPlain = true;
        return stored;
    }
    std::vector<unsigned char> cipher = Base64DecodeRaw(stored.substr(prefix.size()));
    if (cipher.empty()) return "";
    DATA_BLOB inBlob = {};
    inBlob.pbData = cipher.data();
    inBlob.cbData = (DWORD)cipher.size();
    DATA_BLOB outBlob = {};
    if (!CryptUnprotectData(&inBlob, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
        return "";
    }
    std::string plain(reinterpret_cast<const char*>(outBlob.pbData), outBlob.cbData);
    SecureZeroMemory(outBlob.pbData, outBlob.cbData);
    LocalFree(outBlob.pbData);
    return plain;
}

void Backend::LoadConfig() {
    std::wstring userCfgPath = GetUserConfigPath();
    std::wstring legacyCfgPath = GetExeDirectory() + L"config.json";
    DWORD userAttr = GetFileAttributesW(userCfgPath.c_str());
    bool hasUserCfg = (userAttr != INVALID_FILE_ATTRIBUTES && !(userAttr & FILE_ATTRIBUTE_DIRECTORY));
    bool migratedFromLegacy = false;

    std::wstring loadPath = userCfgPath;
    if (!hasUserCfg) {
        DWORD legAttr = GetFileAttributesW(legacyCfgPath.c_str());
        if (legAttr != INVALID_FILE_ATTRIBUTES && !(legAttr & FILE_ATTRIBUTE_DIRECTORY)) {
            loadPath = legacyCfgPath;
            migratedFromLegacy = true;
        }
    }

    json cfg = json::object();
    std::string loadWarning;
    {
        std::ifstream f(loadPath.c_str(), std::ios::binary);
        if (f.is_open()) {
            bool bad = false;
            try {
                cfg = json::parse(f);
                if (!cfg.is_object()) bad = true;
            } catch (const std::exception&) {
                bad = true;
            }
            f.close();
            if (bad) {
                // G-05: never silently drop a corrupt config — the next SaveConfig
                // would overwrite it. Keep a timestamped copy for the user.
                cfg = json::object();
                SYSTEMTIME st{};
                GetLocalTime(&st);
                wchar_t suffix[64] = {};
                swprintf_s(suffix, L".bad-%04u%02u%02u-%02u%02u%02u",
                           st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
                std::wstring backupPath = loadPath + suffix;
                if (CopyFileW(loadPath.c_str(), backupPath.c_str(), FALSE)) {
                    loadWarning = "[Config] config.json is corrupt and was reset to defaults; "
                                  "original saved as " + WideToUtf8(backupPath);
                } else {
                    loadWarning = "[Config] config.json is corrupt and was reset to defaults; "
                                  "backup failed (error " + std::to_string(GetLastError()) + ")";
                }
            }
        }
    }

    // Type-safe accessors: json::value() throws when the stored type does not
    // match the default, which would abort the whole load on one bad field.
    auto JStr = [](const json& o, const char* k, const std::string& def) -> std::string {
        auto it = o.find(k);
        return (it != o.end() && it->is_string()) ? it->get<std::string>() : def;
    };
    auto JBool = [](const json& o, const char* k, bool def) -> bool {
        auto it = o.find(k);
        return (it != o.end() && it->is_boolean()) ? it->get<bool>() : def;
    };
    auto JInt = [](const json& o, const char* k, int def, int lo, int hi) -> int {
        auto it = o.find(k);
        if (it == o.end() || !it->is_number()) return def;
        double v = it->get<double>();
        if (v < lo || v > hi) return def;
        return (int)v;
    };

    bool sawLegacyPlainPass = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);

    if (cfg.contains("dns") && cfg["dns"].is_object()) {
        const auto& d = cfg["dns"];
        m_dns.enabled = JBool(d, "enabled", true);
        m_dns.server = JStr(d, "server", "8.8.8.8");
        m_dns.port = JInt(d, "port", 53, 1, 65535);
        m_dns.blockDoh = JBool(d, "blockDoh", true);
    }

    m_upstreams.clear();
    if (cfg.contains("upstream") && cfg["upstream"].is_array()) {
        for (const auto& u : cfg["upstream"]) {
            if (!u.is_object()) continue;
            UpstreamNode node;
            node.id = JStr(u, "id", "");
            if (node.id.empty()) node.id = GenerateShortId("node");
            node.name = JStr(u, "name", node.id);
            node.type = JStr(u, "type", "Mixed");
            node.addr = JStr(u, "addr", "127.0.0.1:7897");
            node.username = JStr(u, "username", "");
            {
                bool legacyPlain = false;
                node.password = DpapiDecryptPassword(JStr(u, "password", ""), legacyPlain);
                if (legacyPlain && !node.password.empty()) sawLegacyPlainPass = true;
            }
            node.autoCheck = JBool(u, "autoCheck", false);
            node.active = JBool(u, "active", false);
            node.builtin = JBool(u, "builtin", false);
            m_upstreams.push_back(std::move(node));
        }
    }
    EnsureDefaultConfig();

    m_targets.clear();
    if (cfg.contains("targets") && cfg["targets"].is_array()) {
        for (const auto& t : cfg["targets"]) {
            if (!t.is_object()) continue;
            TargetApp app;
            app.id = JStr(t, "id", "");
            if (app.id.empty()) app.id = GenerateShortId("app");
            app.name = JStr(t, "name", "");
            app.path = JStr(t, "path", "");
            app.args = JStr(t, "args", "");
            app.nodeId = JStr(t, "nodeId", "");
            app.dnsMode = JStr(t, "dnsMode", "dot");
            app.syncHandshake = JBool(t, "syncHandshake", false);
            app.autoTree = JBool(t, "autoTree", true);
            app.autoLaunch = JBool(t, "autoLaunch", false);
            {
                std::string um = ToLowerAscii(JStr(t, "udpMode", "block_quic"));
                app.udpMode = (um == "socks5_udp" || um == "direct") ? um : "block_quic";
            }
            app.routeProcesses = ParseRuleArrayOrString(t, "routeProcesses");
            app.directProcesses = ParseRuleArrayOrString(t, "directProcesses");
            app.routeDomains = ParseRuleArrayOrString(t, "routeDomains");
            app.directDomains = ParseRuleArrayOrString(t, "directDomains");
            if (!app.path.empty()) {
                if (app.name.empty()) {
                    app.name = WideToUtf8(GetFileNameFromPath(Utf8ToWide(app.path)));
                }
                m_targets.push_back(std::move(app));
            }
        }
    }

    m_groups.clear();
    if (cfg.contains("groups") && cfg["groups"].is_array()) {
        for (const auto& g : cfg["groups"]) {
            if (!g.is_object()) continue;
            CardGroup grp;
            grp.id = JStr(g, "id", "");
            if (grp.id.empty()) grp.id = GenerateShortId("grp");
            grp.name = JStr(g, "name", "新建卡片组");
            if (g.contains("targetIds") && g["targetIds"].is_array()) {
                for (const auto& tid : g["targetIds"]) {
                    if (tid.is_string()) grp.targetIds.push_back(tid.get<std::string>());
                }
            }
            if (!grp.targetIds.empty()) {
                m_groups.push_back(std::move(grp));
            }
        }
    }

    if (cfg.contains("settings") && cfg["settings"].is_object()) {
        const auto& s = cfg["settings"];
        std::string lang = JStr(s, "language", "zh-CN");
        m_settings.language = (lang == "en") ? "en" : "zh-CN";
        m_settings.checkUrl = JStr(s, "checkUrl", "http://www.google.com/generate_204");
        m_settings.checkIntervalSec = JInt(s, "checkIntervalSec", 60, 1, 86400);
        m_settings.logLevel = JStr(s, "logLevel", "info");
        m_settings.minimizeToTray = JBool(s, "minimizeToTray", true);
        m_settings.strictDns = JBool(s, "strictDns", true);
        if (s.contains("onboardingDone")) {
            m_settings.onboardingDone = JBool(s, "onboardingDone", false);
        } else if (hasUserCfg && (!m_targets.empty() || cfg.contains("upstream"))) {
            // Existing users upgrading keep onboarding suppressed unless re-opened manually.
            m_settings.onboardingDone = true;
        }
    } else if (hasUserCfg && !m_targets.empty()) {
        m_settings.onboardingDone = true;
    }
    }

    if (!loadWarning.empty()) {
        AppendLogLine(loadWarning);
    }

    if (migratedFromLegacy || !hasUserCfg || sawLegacyPlainPass) {
        SaveConfig();
    }
}

void Backend::SaveConfig() {
    std::lock_guard<std::mutex> saveLock(m_saveMutex);
    json cfg;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        cfg["dns"] = {
            {"enabled", m_dns.enabled},
            {"server", m_dns.server},
            {"port", m_dns.port},
            {"blockDoh", m_dns.blockDoh}
        };

        json upArr = json::array();
        for (const auto& u : m_upstreams) {
            upArr.push_back({
                {"id", u.id},
                {"name", u.name},
                {"type", u.type},
                {"addr", u.addr},
                {"username", u.username},
                {"password", DpapiEncryptPassword(u.password)},
                {"autoCheck", u.autoCheck},
                {"active", u.active},
                {"builtin", u.builtin}
            });
        }
        cfg["upstream"] = std::move(upArr);

        json tgtArr = json::array();
        for (const auto& t : m_targets) {
            tgtArr.push_back({
                {"id", t.id},
                {"name", t.name},
                {"path", t.path},
                {"args", t.args},
                {"nodeId", t.nodeId},
                {"dnsMode", t.dnsMode},
                {"syncHandshake", t.syncHandshake},
                {"autoTree", t.autoTree},
                {"autoLaunch", t.autoLaunch},
                {"udpMode", t.udpMode},
                {"routeProcesses", t.routeProcesses},
                {"directProcesses", t.directProcesses},
                {"routeDomains", t.routeDomains},
                {"directDomains", t.directDomains}
            });
        }
        cfg["targets"] = std::move(tgtArr);

        json grpArr = json::array();
        for (const auto& g : m_groups) {
            grpArr.push_back({
                {"id", g.id},
                {"name", g.name},
                {"targetIds", g.targetIds}
            });
        }
        cfg["groups"] = std::move(grpArr);

        cfg["settings"] = {
            {"language", m_settings.language},
            {"checkUrl", m_settings.checkUrl},
            {"checkIntervalSec", m_settings.checkIntervalSec},
            {"logLevel", m_settings.logLevel},
            {"minimizeToTray", m_settings.minimizeToTray},
            {"strictDns", m_settings.strictDns},
            {"onboardingDone", m_settings.onboardingDone}
        };
    }

    std::wstring cfgPath = GetUserConfigPath();
    std::wstring tmpPath = cfgPath + L".tmp";
    std::string saveError;
    {
        std::ofstream f(tmpPath.c_str(), std::ios::binary | std::ios::trunc);
        if (!f.is_open()) {
            saveError = "cannot open " + WideToUtf8(tmpPath);
        } else {
            std::string dumped = cfg.dump(2, ' ', false, json::error_handler_t::replace);
            f.write(dumped.data(), (std::streamsize)dumped.size());
            f.flush();
            bool wrote = !f.fail();
            f.close();
            if (!wrote || f.fail()) {
                saveError = "write failed (disk full?)";
            }
        }
    }
    if (saveError.empty() &&
        !MoveFileExW(tmpPath.c_str(), cfgPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        saveError = "replace failed (error " + std::to_string(GetLastError()) + ")";
    }
    if (!saveError.empty()) {
        DeleteFileW(tmpPath.c_str());  // never leave a half-written .tmp behind
        AppendLogLine("[Config] Failed to save config.json: " + saveError +
                      " — changes are kept in memory only");
    }
}

void Backend::SetAutostartMode(bool enabled) {
    m_autostartMode = enabled;
}

void Backend::Start() {
    if (m_running.exchange(true)) return;

    // Bind stats UDP socket (45002)
    SOCKET statsSock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (statsSock != INVALID_SOCKET) {
        sockaddr_in addr = {};
        addr.sin_family = AF_INET;
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        addr.sin_port = htons(45002);
        if (bind(statsSock, (sockaddr*)&addr, sizeof(addr)) != 0) {
            closesocket(statsSock);
            statsSock = INVALID_SOCKET;
        } else {
            u_long nb = 1;
            ioctlsocket(statsSock, FIONBIO, &nb);
        }
    }
    m_statsSock = (uintptr_t)statsSock;

    // Bind dynamic UDP log socket
    SOCKET logSock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (logSock != INVALID_SOCKET) {
        sockaddr_in addr = {};
        addr.sin_family = AF_INET;
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        addr.sin_port = 0;
        if (bind(logSock, (sockaddr*)&addr, sizeof(addr)) == 0) {
            int len = sizeof(addr);
            getsockname(logSock, (sockaddr*)&addr, &len);
            m_logPort = ntohs(addr.sin_port);
            u_long nb = 1;
            ioctlsocket(logSock, FIONBIO, &nb);
        } else {
            closesocket(logSock);
            logSock = INVALID_SOCKET;
        }
    }
    m_logSock = (uintptr_t)logSock;

    m_lastSampleTick = GetTickCount();
    m_telemetryThread = std::thread(&Backend::TelemetryLoop, this);
    m_watcherThread = std::thread(&Backend::WatcherLoop, this);
    if (m_autostartMode) {
        m_autostartThread = std::thread(&Backend::AutostartSchedulerLoop, this);
    }
}

void Backend::Stop() {
    if (!m_running.exchange(false)) return;
    m_autostartCv.notify_all();
    SOCKET statsSock = (SOCKET)m_statsSock;
    SOCKET logSock = (SOCKET)m_logSock;
    if (statsSock != INVALID_SOCKET) {
        closesocket(statsSock);
        m_statsSock = (uintptr_t)INVALID_SOCKET;
    }
    if (logSock != INVALID_SOCKET) {
        closesocket(logSock);
        m_logSock = (uintptr_t)INVALID_SOCKET;
    }
    if (m_telemetryThread.joinable()) m_telemetryThread.join();
    if (m_watcherThread.joinable()) m_watcherThread.join();
    if (m_autostartThread.joinable()) m_autostartThread.join();
}

// UDP payloads are untrusted bytes. Keep valid UTF-8 as-is; otherwise decode
// as the ANSI code page (core may log in CP_ACP) so JSON serialization never
// sees invalid UTF-8.
static std::string NormalizeToUtf8(const char* buf, int len) {
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, buf, len, NULL, 0) > 0) {
        return std::string(buf, len);
    }
    int wlen = MultiByteToWideChar(CP_ACP, 0, buf, len, NULL, 0);
    if (wlen <= 0) return std::string();
    std::wstring w(wlen, L'\0');
    MultiByteToWideChar(CP_ACP, 0, buf, len, &w[0], wlen);
    return WideToUtf8(w);
}

void Backend::HandleUdpPacket(const char* buf, int len) {
    if (!buf || len <= 0) return;
    std::string msg = NormalizeToUtf8(buf, len);
    while (!msg.empty() && (msg.back() == '\n' || msg.back() == '\r')) {
        msg.pop_back();
    }
    if (msg.empty()) return;

    if (msg.rfind("[stats]", 0) == 0) {
        ParseStatsPacket(msg);
    } else {
        AppendLogLine(msg);
    }
}

void Backend::ParseStatsPacket(const std::string& msg) {
    ProcessLiveStats st;
    size_t pos = 7;
    while (pos < msg.size() && msg[pos] == ' ') pos++;
    while (pos < msg.size()) {
        size_t eq = msg.find(':', pos);
        if (eq == std::string::npos) break;
        std::string key = msg.substr(pos, eq - pos);
        size_t bar = msg.find('|', eq + 1);
        if (bar == std::string::npos) bar = msg.size();
        std::string val = msg.substr(eq + 1, bar - eq - 1);

        if (key == "pid") st.pid = (DWORD)strtoul(val.c_str(), nullptr, 10);
        else if (key == "ppid") st.ppid = (DWORD)strtoul(val.c_str(), nullptr, 10);
        else if (key == "guid") st.guid = val;
        else if (key == "up") st.up = strtoull(val.c_str(), nullptr, 10);
        else if (key == "down") st.down = strtoull(val.c_str(), nullptr, 10);
        else if (key == "lat") st.latency = atoi(val.c_str());
        else if (key == "conns") st.conns = atoi(val.c_str());
        else if (key == "node") st.node = val;
        else if (key == "dns") st.dns = val;

        pos = bar + 1;
    }

    if (st.pid == 0) return;
    st.lastUpdateTick = GetTickCount();

    std::lock_guard<std::mutex> lock(m_mutex);
    m_liveStats[st.pid] = std::move(st);
}

void Backend::AppendLogLine(const std::string& line) {
    LogEntry entry;
    FILETIME received{};
    GetSystemTimeAsFileTime(&received);
    entry.receivedMs = FileTimeToUnixMs(
        (static_cast<ULONGLONG>(received.dwHighDateTime) << 32) | received.dwLowDateTime);
    entry.time = CurrentTimeHMS();
    entry.text = line;

    // Extract tag like [DNS-Proxy], [Proxy], [Init]
    size_t firstOpen = line.find('[');
    size_t scan = 0;
    while (firstOpen != std::string::npos) {
        size_t close = line.find(']', firstOpen + 1);
        if (close == std::string::npos) break;
        std::string token = line.substr(firstOpen + 1, close - firstOpen - 1);
        // Skip relative timestamp & PID:TID headers
        if (token.find('.') == std::string::npos && token.find(':') == std::string::npos) {
            entry.tag = token;
            break;
        }
        scan = close + 1;
        firstOpen = line.find('[', scan);
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    entry.seq = ++m_logSeq; // assigned under m_mutex so concurrent writers never share a seq
    m_logs.push_back(entry);
    if (m_logs.size() > 400) {
        m_logs.pop_front();
    }

    // Parse DNS records from [DNS-Proxy] / [DNS] lines
    // e.g. "[DNS-Proxy] resolved: example.com -> [1.2.3.4] (1 IPs)"
    // or   "[DNS] Query: example.com -> A: [1.2.3.4]"
    size_t arrow = line.find(" -> ");
    if (arrow != std::string::npos && entry.tag.find("DNS") != std::string::npos) {
        std::string domain;
        size_t resPos = line.find("resolved: ");
        size_t qPos = line.find("Query: ");
        if (resPos != std::string::npos && resPos + 10 < arrow) {
            domain = line.substr(resPos + 10, arrow - (resPos + 10));
        } else if (qPos != std::string::npos && qPos + 7 < arrow) {
            domain = line.substr(qPos + 7, arrow - (qPos + 7));
        }
        if (!domain.empty()) {
            DnsRecordEntry dnsRec;
            dnsRec.time = entry.time;
            dnsRec.domain = domain;
            dnsRec.ips = line.substr(arrow + 4);
            dnsRec.kind = entry.tag;
            m_dnsLogs.push_front(std::move(dnsRec));
            if (m_dnsLogs.size() > 150) {
                m_dnsLogs.pop_back();
            }
        }
    }
}

void Backend::SampleThroughput() {
    std::lock_guard<std::mutex> lock(m_mutex);
    DWORD now = GetTickCount();
    DWORD elapsedMs = now - m_lastSampleTick;
    if (elapsedMs < 900) return;

    uint64_t totalUp = 0;
    uint64_t totalDown = 0;
    for (auto it = m_liveStats.begin(); it != m_liveStats.end();) {
        if (now - it->second.lastUpdateTick > 15000) {
            it = m_liveStats.erase(it);
        } else {
            totalUp += it->second.up;
            totalDown += it->second.down;
            ++it;
        }
    }

    uint64_t deltaUp = (totalUp >= m_prevTotalUp) ? (totalUp - m_prevTotalUp) : 0;
    uint64_t deltaDown = (totalDown >= m_prevTotalDown) ? (totalDown - m_prevTotalDown) : 0;
    m_prevTotalUp = totalUp;
    m_prevTotalDown = totalDown;
    m_lastSampleTick = now;

    double sec = elapsedMs / 1000.0;
    ThroughputPoint pt;
    pt.label = CurrentTimeHMS();
    pt.upBytesPerSec = (uint64_t)(deltaUp / sec);
    pt.downBytesPerSec = (uint64_t)(deltaDown / sec);
    m_throughput.push_back(std::move(pt));
    while (m_throughput.size() > 60) {
        m_throughput.pop_front();
    }
}

void Backend::TelemetryLoop() {
    char buf[2048];
    DWORD lastTickNotify = GetTickCount();

    while (m_running) {
        SOCKET statsSock = (SOCKET)m_statsSock;
        SOCKET logSock = (SOCKET)m_logSock;
        fd_set rfds;
        FD_ZERO(&rfds);
        if (statsSock != INVALID_SOCKET) FD_SET(statsSock, &rfds);
        if (logSock != INVALID_SOCKET) FD_SET(logSock, &rfds);

        timeval tv = { 0, 200000 };
        if (statsSock != INVALID_SOCKET || logSock != INVALID_SOCKET) {
            select(0, &rfds, NULL, NULL, &tv);
        } else {
            Sleep(200);
        }

        if (statsSock != INVALID_SOCKET) {
            int n = recv(statsSock, buf, sizeof(buf) - 1, 0);
            while (n > 0) {
                HandleUdpPacket(buf, n);
                n = recv(statsSock, buf, sizeof(buf) - 1, 0);
            }
        }
        if (logSock != INVALID_SOCKET) {
            int n = recv(logSock, buf, sizeof(buf) - 1, 0);
            while (n > 0) {
                HandleUdpPacket(buf, n);
                n = recv(logSock, buf, sizeof(buf) - 1, 0);
            }
        }

        DWORD now = GetTickCount();
        if (now - lastTickNotify >= 1000) {
            lastTickNotify = now;
            SampleThroughput();
            RunAutoChecksIfDue();
            // Keep telemetry and child tracking alive without building hidden UI.
            if (m_mainHwnd && (!IsWindowVisible(m_mainHwnd) || IsIconic(m_mainHwnd))) continue;
            std::function<void(const std::string&, const json&)> cb;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                cb = m_notifyCb;
            }
            if (cb) {
                try {
                    cb("tick", BuildDashboardState());
                } catch (...) {
                    // A failed snapshot must not kill the telemetry thread.
                }
            }
        }
    }
}

static std::wstring ComputeDedicatedInstallPrefix(const std::wstring& pathKey) {
    size_t slash = pathKey.find_last_of(L"\\/");
    if (slash == std::wstring::npos || slash <= 3) return L"";
    std::wstring dir = pathKey.substr(0, slash + 1);
    const wchar_t* kGenericDirs[] = {
        L"\\windows\\", L"\\system32\\", L"\\syswow64\\",
        L"\\desktop\\", L"\\downloads\\"
    };
    for (const wchar_t* g : kGenericDirs) {
        if (dir.find(g) != std::wstring::npos) return L"";
    }
    if (dir.rfind(L":\\program files\\", 1) != std::wstring::npos && dir.size() <= 20) return L"";
    if (dir.rfind(L":\\program files (x86)\\", 1) != std::wstring::npos && dir.size() <= 26) return L"";
    return dir;
}

static bool IsUpdateGuardNoiseProcess(const std::wstring& imageName) {
    std::wstring lower = imageName;
    if (!lower.empty()) CharLowerBuffW(&lower[0], (DWORD)lower.size());
    const wchar_t* kNoise[] = {
        L"crashpad", L"crashreporter", L"createdump", L"werfault", L"conhost", L"dllhost"
    };
    for (const wchar_t* k : kNoise) {
        if (lower.find(k) != std::wstring::npos) return true;
    }
    return false;
}

static ULONGLONG CurrentFileTimeTicks() {
    FILETIME ft = {};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER ui = {};
    ui.LowPart = ft.dwLowDateTime;
    ui.HighPart = ft.dwHighDateTime;
    return ui.QuadPart;
}

void Backend::WatcherLoop() {
    while (m_running) {
        Sleep(500);

        // Snapshot active watched roots; drop roots whose target disappeared
        // or whose smart tracking was turned off.
        struct RootCheck {
            DWORD rootPid = 0;
            TargetApp target;
        };
        std::vector<RootCheck> checks;
        std::vector<std::pair<DWORD, std::string>> droppedRoots;
        bool hasGuards = false;
        ULONGLONG nowMs = GetTickCount64();
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto it = m_watchedRoots.begin(); it != m_watchedRoots.end();) {
                const TargetApp* found = nullptr;
                for (const auto& t : m_targets) {
                    if (t.id == it->targetId) { found = &t; break; }
                }
                if (!found || !found->autoTree) {
                    droppedRoots.emplace_back(it->rootPid, found ? found->name : it->targetId);
                    it = m_watchedRoots.erase(it);
                    continue;
                }
                checks.push_back({ it->rootPid, *found });
                ++it;
            }
            for (auto git = m_updateGuards.begin(); git != m_updateGuards.end();) {
                if (nowMs >= git->expiresTickMs) {
                    git = m_updateGuards.erase(git);
                } else {
                    ++git;
                }
            }
            hasGuards = !m_updateGuards.empty();
        }
        for (const auto& dropped : droppedRoots) {
            AppendLogLine("[Watch] Stopped tracking PID " + std::to_string(dropped.first) +
                " for " + dropped.second + " (smart tracking disabled)");
        }
        if (checks.empty() && !hasGuards) continue;

        for (const auto& item : checks) {
            DWORD rootPid = item.rootPid;
            HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, rootPid);
            bool rootAlive = h && WaitForSingleObject(h, 0) != WAIT_OBJECT_0;
            if (h) CloseHandle(h);
            if (!rootAlive) {
                bool armedGuard = false;
                {
                    std::lock_guard<std::mutex> lock(m_mutex);
                    m_watchedRoots.erase(
                        std::remove_if(m_watchedRoots.begin(), m_watchedRoots.end(),
                            [rootPid](const WatchedRoot& r) { return r.rootPid == rootPid; }),
                        m_watchedRoots.end());

                    bool stillWatched = false;
                    for (const auto& w : m_watchedRoots) {
                        if (w.targetId == item.target.id) { stillWatched = true; break; }
                    }
                    auto stopIt = m_manualStopUntilMs.find(item.target.id);
                    bool manualStopped = (stopIt != m_manualStopUntilMs.end() && nowMs < stopIt->second);
                    if (!stillWatched && !manualStopped) {
                        m_updateGuards.erase(
                            std::remove_if(m_updateGuards.begin(), m_updateGuards.end(),
                                [&](const UpdateGuardEntry& g) { return g.targetId == item.target.id; }),
                            m_updateGuards.end());
                        std::wstring pathKey = NormalizePathKeyUtf8(item.target.path);
                        if (!pathKey.empty()) {
                            UpdateGuardEntry g;
                            g.targetId = item.target.id;
                            g.targetName = item.target.name;
                            g.targetPathKey = pathKey;
                            g.installDirPrefix = ComputeDedicatedInstallPrefix(pathKey);
                            g.exeBaseName = GetFileNameFromPath(pathKey);
                            g.armedFileTimeTicks = CurrentFileTimeTicks();
                            g.expiresTickMs = nowMs + 60000ULL;
                            m_updateGuards.push_back(std::move(g));
                            armedGuard = true;
                        }
                    }
                }
                AppendLogLine("[Watch] Root PID " + std::to_string(rootPid) +
                    " exited; stopped tracking for " + item.target.name);
                if (armedGuard) {
                    AppendLogLine("[UpdateGuard] Armed 60s post-exit watch for " + item.target.name);
                }
                continue;
            }

            std::vector<DWORD> tree = CollectProcessTree(rootPid);
            std::map<DWORD, ULONGLONG> currentPids;
            for (DWORD cpid : tree) {
                ULONGLONG ct = 0;
                GetProcessCreationTimeTicks(cpid, ct);
                currentPids[cpid] = ct;
            }

            std::vector<DWORD> toInject;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                for (auto& w : m_watchedRoots) {
                    if (w.rootPid != rootPid) continue;
                    // Prune exited PIDs and entries whose PID was reused by a new process.
                    for (auto kit = w.knownPids.begin(); kit != w.knownPids.end();) {
                        auto cur = currentPids.find(kit->first);
                        bool gone = (cur == currentPids.end());
                        bool reused = !gone && kit->second != 0 && cur->second != 0 &&
                                      kit->second != cur->second;
                        if (gone || reused) kit = w.knownPids.erase(kit);
                        else ++kit;
                    }
                    for (const auto& kv : currentPids) {
                        auto known = w.knownPids.find(kv.first);
                        bool sameProcess = known != w.knownPids.end() &&
                            (known->second == 0 || kv.second == 0 || known->second == kv.second);
                        if (!sameProcess) {
                            w.knownPids[kv.first] = kv.second;
                            toInject.push_back(kv.first);
                        }
                    }
                    break;
                }
            }

            if (toInject.empty()) continue;
            ProxyLaunchConfig lcfg;
            BuildLaunchConfigForTarget(item.target, lcfg);

            for (DWORD cpid : toInject) {
                if (IsPidInjected(cpid)) continue; // already taken over by core CreateProcess hook
                std::string childName = WideToUtf8(GetProcessImageName(cpid));
                if (childName.empty()) childName = "unknown";
                std::string err;
                if (InjectProcessByPid(cpid, lcfg, err, false)) {
                    AppendLogLine("[Watch] Auto-injected child PID " + std::to_string(cpid) +
                        " (" + childName + ") for " + item.target.name);
                } else {
                    AppendLogLine("[Watch] Auto-inject failed for child PID " + std::to_string(cpid) +
                        " (" + childName + ") for " + item.target.name + ": " + err);
                }
            }
        }

        // Process active 60s UpdateGuard watches (catches Squirrel / self-update relaunches)
        std::vector<UpdateGuardEntry> guardsSnap;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            guardsSnap = m_updateGuards;
        }
        if (!guardsSnap.empty()) {
            auto running = EnumerateProcessesDetailed();
            for (const auto& g : guardsSnap) {
                TargetApp app;
                bool targetExists = false;
                {
                    std::lock_guard<std::mutex> lock(m_mutex);
                    for (const auto& t : m_targets) {
                        if (t.id == g.targetId) { app = t; targetExists = true; break; }
                    }
                }
                if (!targetExists) continue;

                for (const auto& p : running) {
                    if (p.injected || p.fullPath.empty()) continue;
                    if (g.seenPids.count(p.pid)) continue;
                    if (p.creationTicks > 0 && p.creationTicks + 20000000ULL < g.armedFileTimeTicks) continue;
                    if (IsUpdateGuardNoiseProcess(p.name)) continue;

                    std::wstring pKey = NormalizePathKey(p.fullPath);
                    bool exactPath = (pKey == g.targetPathKey);
                    bool sameDir = !g.installDirPrefix.empty() &&
                                   pKey.size() > g.installDirPrefix.size() &&
                                   pKey.compare(0, g.installDirPrefix.size(), g.installDirPrefix) == 0;
                    if (!exactPath && !sameDir) continue;

                    {
                        std::lock_guard<std::mutex> lock(m_mutex);
                        for (auto& wg : m_updateGuards) {
                            if (wg.targetId == g.targetId) {
                                wg.seenPids.insert(p.pid);
                                break;
                            }
                        }
                    }

                    ProxyLaunchConfig lcfg;
                    BuildLaunchConfigForTarget(app, lcfg);
                    std::string err;
                    std::function<void(const std::string&, const json&)> notify;
                    if (InjectProcessByPid(p.pid, lcfg, err, false)) {
                        {
                            std::lock_guard<std::mutex> lock(m_mutex);
                            if (exactPath) {
                                if (app.autoTree) {
                                    WatchedRoot wr;
                                    wr.rootPid = p.pid;
                                    wr.targetId = app.id;
                                    wr.knownPids[p.pid] = p.creationTicks;
                                    m_watchedRoots.push_back(std::move(wr));
                                }
                                m_updateGuards.erase(
                                    std::remove_if(m_updateGuards.begin(), m_updateGuards.end(),
                                        [&](const UpdateGuardEntry& u) { return u.targetId == g.targetId; }),
                                    m_updateGuards.end());
                            }
                            notify = m_notifyCb;
                        }
                        AppendLogLine("[UpdateGuard] Re-attached PID " + std::to_string(p.pid) +
                            " (" + WideToUtf8(p.name) + ") for " + g.targetName);
                        if (notify) {
                            notify("updateGuard", {
                                {"kind", "reattached"},
                                {"targetId", g.targetId},
                                {"targetName", g.targetName},
                                {"pid", p.pid},
                                {"exe", WideToUtf8(p.name)}
                            });
                        }
                        if (exactPath) break;
                    } else if (err.find("Administrator") != std::string::npos ||
                               err.find("elevated") != std::string::npos ||
                               err.find("UAC") != std::string::npos ||
                               err.find("ACCESS_DENIED") != std::string::npos ||
                               err.find("denied") != std::string::npos ||
                               err.find("权限") != std::string::npos) {
                        {
                            std::lock_guard<std::mutex> lock(m_mutex);
                            m_updateGuards.erase(
                                std::remove_if(m_updateGuards.begin(), m_updateGuards.end(),
                                    [&](const UpdateGuardEntry& u) { return u.targetId == g.targetId; }),
                                m_updateGuards.end());
                            notify = m_notifyCb;
                        }
                        AppendLogLine("[UpdateGuard] Escaped elevated launch PID " + std::to_string(p.pid) +
                            " (" + WideToUtf8(p.name) + ") for " + g.targetName + ": " + err);
                        if (notify) {
                            notify("updateGuard", {
                                {"kind", "escaped"},
                                {"targetId", g.targetId},
                                {"targetName", g.targetName},
                                {"pid", p.pid},
                                {"exe", WideToUtf8(p.name)}
                            });
                        }
                        break;
                    }
                }
            }
        }
    }
}

void Backend::AutostartSchedulerLoop() {
    {
        std::unique_lock<std::mutex> lk(m_autostartMutex);
        m_autostartCv.wait_for(lk, std::chrono::milliseconds(1000), [this] { return !m_running.load(); });
    }
    if (!m_running.load()) return;

    const ULONGLONG startMs = GetTickCount64();
    const ULONGLONG deadlineMs = startMs + 60000ULL;
    std::set<std::string> handledIds;
    bool loggedStart = false;
    bool loggedSvcWait = false;
    int launchedCount = 0;

    while (m_running.load()) {
        std::vector<TargetApp> pending;
        std::string checkUrl;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            checkUrl = m_settings.checkUrl;
            for (const auto& t : m_targets) {
                if (t.autoLaunch && handledIds.count(t.id) == 0) {
                    pending.push_back(t);
                }
            }
        }
        if (pending.empty()) break;

        if (!loggedStart) {
            loggedStart = true;
            AppendLogLine("[AutoLaunch] Scheduler started for " + std::to_string(pending.size()) + " target(s)");
        }

        // Briefly wait for the Windows service broker if installed and still starting at boot.
        ServiceStatusInfo svc = QueryWatchdogServiceStatus();
        if (svc.installed && !svc.running && (GetTickCount64() - startMs) < 10000ULL) {
            if (!loggedSvcWait) {
                loggedSvcWait = true;
                AppendLogLine("[AutoLaunch] Waiting for GhostProxifier service before launching targets...");
            }
            std::unique_lock<std::mutex> lk(m_autostartMutex);
            m_autostartCv.wait_for(lk, std::chrono::milliseconds(1500), [this] { return !m_running.load(); });
            continue;
        }

        std::map<std::string, UpstreamNode> nodesToProbe;
        for (const auto& t : pending) {
            UpstreamNode node = FindUpstreamSnapshot(t.nodeId);
            if (!node.id.empty() && nodesToProbe.find(node.id) == nodesToProbe.end()) {
                nodesToProbe[node.id] = std::move(node);
            }
        }

        std::map<std::string, bool> nodeReady;
        for (const auto& kv : nodesToProbe) {
            if (!m_running.load()) break;
            int lat = TestSingleUpstream(kv.second, checkUrl);
            nodeReady[kv.first] = (lat >= 0);
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto& u : m_upstreams) {
                if (u.id == kv.first) {
                    u.latencyMs = lat;
                    u.lastCheck = CurrentTimeHMS();
                    break;
                }
            }
        }
        if (!m_running.load()) break;

        bool anyReady = false;
        for (const auto& t : pending) {
            UpstreamNode node = FindUpstreamSnapshot(t.nodeId);
            if (nodeReady[node.id]) {
                anyReady = true;
                break;
            }
        }

        if (anyReady) {
            auto running = EnumerateProcessesDetailed();
            for (const auto& orig : pending) {
                if (!m_running.load()) break;

                TargetApp app;
                bool stillEligible = false;
                {
                    std::lock_guard<std::mutex> lock(m_mutex);
                    for (const auto& cur : m_targets) {
                        if (cur.id == orig.id && cur.autoLaunch) {
                            app = cur;
                            stillEligible = true;
                            break;
                        }
                    }
                }
                if (!stillEligible) {
                    handledIds.insert(orig.id);
                    continue;
                }

                UpstreamNode resolved = FindUpstreamSnapshot(app.nodeId);
                if (!nodeReady[resolved.id]) continue;

                bool alreadyRunning = false;
                if (!IsUwpTargetPath(app.path)) {
                    const std::wstring key = NormalizePathKeyUtf8(app.path);
                    for (const auto& p : running) {
                        if (ProcessMatchesPath(p, key)) {
                            alreadyRunning = true;
                            break;
                        }
                    }
                }
                if (alreadyRunning) {
                    handledIds.insert(app.id);
                    AppendLogLine("[AutoLaunch] " + app.name + " already running; skipped");
                    continue;
                }

                ProxyLaunchConfig lcfg;
                BuildLaunchConfigForTarget(app, lcfg);
                DWORD pid = 0;
                std::string err;
                if (LaunchProcessSuspendedAndInject(Utf8ToWide(app.path), Utf8ToWide(app.args), lcfg, pid, err)) {
                    handledIds.insert(app.id);
                    launchedCount++;
                    if (app.autoTree && pid > 0) {
                        ULONGLONG rootCreation = 0;
                        GetProcessCreationTimeTicks(pid, rootCreation);
                        std::lock_guard<std::mutex> lock(m_mutex);
                        WatchedRoot wr;
                        wr.rootPid = pid;
                        wr.targetId = app.id;
                        wr.knownPids[pid] = rootCreation;
                        m_watchedRoots.push_back(std::move(wr));
                    }
                    AppendLogLine("[AutoLaunch] Launched & injected " + app.name +
                        " (PID " + std::to_string(pid) + ") via " + lcfg.nodeName);
                } else {
                    handledIds.insert(app.id);
                    AppendLogLine("[AutoLaunch] Failed to launch " + app.name + ": " + err);
                }
            }
        }

        if (GetTickCount64() >= deadlineMs) break;

        {
            std::unique_lock<std::mutex> lk(m_autostartMutex);
            m_autostartCv.wait_for(lk, std::chrono::milliseconds(2000), [this] { return !m_running.load(); });
        }
    }

    if (!m_running.load()) return;

    int remaining = 0;
    std::function<void(const std::string&, const json&)> notify;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const auto& t : m_targets) {
            if (t.autoLaunch && handledIds.count(t.id) == 0) remaining++;
        }
        notify = m_notifyCb;
    }

    if (remaining > 0) {
        AppendLogLine("[AutoLaunch] Upstream readiness deadline expired; skipped remaining " +
            std::to_string(remaining) + " app(s)");
        if (notify) {
            notify("autoLaunch", {
                {"kind", "timeout"},
                {"skipped", remaining},
                {"launched", launchedCount}
            });
        }
    } else if (launchedCount > 0) {
        AppendLogLine("[AutoLaunch] Completed: launched " + std::to_string(launchedCount) + " app(s)");
        if (notify) {
            notify("autoLaunch", {
                {"kind", "launched"},
                {"count", launchedCount}
            });
        }
    }
}

static std::string Base64EncodeAscii(const std::string& in) {
    static const char kTbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((in.size() + 2) / 3) * 4);
    for (size_t i = 0; i < in.size(); i += 3) {
        unsigned int b = ((unsigned char)in[i]) << 16;
        if (i + 1 < in.size()) b |= ((unsigned char)in[i + 1]) << 8;
        if (i + 2 < in.size()) b |= ((unsigned char)in[i + 2]);
        out.push_back(kTbl[(b >> 18) & 0x3F]);
        out.push_back(kTbl[(b >> 12) & 0x3F]);
        out.push_back((i + 1 < in.size()) ? kTbl[(b >> 6) & 0x3F] : '=');
        out.push_back((i + 2 < in.size()) ? kTbl[b & 0x3F] : '=');
    }
    return out;
}

static bool RecvExactBlocking(SOCKET s, char* buf, int len) {
    int got = 0;
    while (got < len) {
        int n = recv(s, buf + got, len - got, 0);
        if (n <= 0) return false;
        got += n;
    }
    return true;
}

static bool Socks5TunnelHandshake(
    SOCKET s,
    const std::string& targetHost,
    int targetPort,
    const std::string& user,
    const std::string& pass,
    std::string& outErr) {
    bool hasAuth = (!user.empty() || !pass.empty());
    char greet[4];
    int greetLen = 0;
    if (hasAuth) {
        greet[0] = 0x05; greet[1] = 0x02; greet[2] = 0x00; greet[3] = 0x02;
        greetLen = 4;
    } else {
        greet[0] = 0x05; greet[1] = 0x01; greet[2] = 0x00;
        greetLen = 3;
    }
    if (send(s, greet, greetLen, 0) != greetLen) {
        outErr = "发送 SOCKS5 握手失败";
        return false;
    }

    unsigned char choice[2] = {};
    if (!RecvExactBlocking(s, (char*)choice, 2) || choice[0] != 0x05) {
        outErr = "无效的 SOCKS5 握手响应";
        return false;
    }
    if (choice[1] == 0x02) {
        if (!hasAuth || user.size() > 255 || pass.size() > 255) {
            outErr = "SOCKS5 需要有效的用户名与密码";
            return false;
        }
        std::vector<char> authReq;
        authReq.push_back(0x01);
        authReq.push_back((char)(unsigned char)user.size());
        authReq.insert(authReq.end(), user.begin(), user.end());
        authReq.push_back((char)(unsigned char)pass.size());
        authReq.insert(authReq.end(), pass.begin(), pass.end());
        if (send(s, authReq.data(), (int)authReq.size(), 0) != (int)authReq.size()) {
            outErr = "发送 SOCKS5 认证失败";
            return false;
        }
        unsigned char authResp[2] = {};
        if (!RecvExactBlocking(s, (char*)authResp, 2) || authResp[1] != 0x00) {
            outErr = "SOCKS5 用户名或密码认证失败";
            return false;
        }
    } else if (choice[1] != 0x00) {
        outErr = "SOCKS5 代理不支持当前认证方式";
        return false;
    }

    std::vector<char> req;
    req.push_back(0x05);
    req.push_back(0x01);
    req.push_back(0x00);

    struct in_addr a4 = {};
    struct in6_addr a6 = {};
    if (inet_pton(AF_INET, targetHost.c_str(), &a4) == 1) {
        req.push_back(0x01);
        const char* p4 = (const char*)&a4;
        req.insert(req.end(), p4, p4 + 4);
    } else if (inet_pton(AF_INET6, targetHost.c_str(), &a6) == 1) {
        req.push_back(0x04);
        const char* p6 = (const char*)&a6;
        req.insert(req.end(), p6, p6 + 16);
    } else {
        if (targetHost.empty() || targetHost.size() > 255) {
            outErr = "目标域名长度无效";
            return false;
        }
        req.push_back(0x03);
        req.push_back((char)(unsigned char)targetHost.size());
        req.insert(req.end(), targetHost.begin(), targetHost.end());
    }
    unsigned short netPort = htons((unsigned short)targetPort);
    const char* pp = (const char*)&netPort;
    req.push_back(pp[0]);
    req.push_back(pp[1]);

    if (send(s, req.data(), (int)req.size(), 0) != (int)req.size()) {
        outErr = "发送 SOCKS5 CONNECT 失败";
        return false;
    }

    unsigned char hdr[4] = {};
    if (!RecvExactBlocking(s, (char*)hdr, 4) || hdr[0] != 0x05) {
        outErr = "无效的 SOCKS5 CONNECT 响应";
        return false;
    }
    int drainLen = 0;
    if (hdr[3] == 0x01) drainLen = 6;
    else if (hdr[3] == 0x04) drainLen = 18;
    else if (hdr[3] == 0x03) {
        unsigned char dlen = 0;
        if (!RecvExactBlocking(s, (char*)&dlen, 1)) return false;
        drainLen = (int)dlen + 2;
    } else {
        outErr = "未知的 SOCKS5 地址类型";
        return false;
    }
    if (drainLen > 0) {
        std::vector<char> trash(drainLen);
        if (!RecvExactBlocking(s, trash.data(), drainLen)) return false;
    }
    if (hdr[1] != 0x00) {
        outErr = "SOCKS5 CONNECT 被拒绝 (REP=" + std::to_string((unsigned)hdr[1]) + ")";
        return false;
    }
    return true;
}

UpstreamNode Backend::FindUpstreamSnapshot(const std::string& preferredNodeId) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!preferredNodeId.empty()) {
        for (const auto& u : m_upstreams) {
            if (u.id == preferredNodeId) return u;
        }
    }
    for (const auto& u : m_upstreams) {
        if (u.active) return u;
    }
    if (!m_upstreams.empty()) return m_upstreams.front();
    UpstreamNode fallback;
    fallback.name = "Direct";
    fallback.addr = "127.0.0.1:7897";
    return fallback;
}

void Backend::BuildLaunchConfig(
    const std::string& preferredNodeId,
    const std::string& dnsMode,
    bool syncHandshake,
    bool autoTree,
    const std::string& guid,
    ProxyLaunchConfig& outCfg) const {
    UpstreamNode node = FindUpstreamSnapshot(preferredNodeId);
    size_t colon = node.addr.rfind(':');
    if (colon != std::string::npos) {
        outCfg.proxyIp = node.addr.substr(0, colon);
        outCfg.proxyPort = atoi(node.addr.substr(colon + 1).c_str());
    }
    outCfg.proxyType = node.type;
    outCfg.proxyUser = node.username;
    outCfg.proxyPass = node.password;
    outCfg.nodeName = node.name;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        outCfg.dnsIp = m_dns.server;
        outCfg.dnsPort = m_dns.port;
        outCfg.logPort = m_logPort;
        outCfg.dnsMode = dnsMode.empty() ? (m_dns.enabled ? "dot" : "system") : dnsMode;
    }
    outCfg.syncHandshake = syncHandshake;
    outCfg.autoTree = autoTree;
    outCfg.guid = guid;
}

void Backend::BuildLaunchConfigForTarget(const TargetApp& app, ProxyLaunchConfig& outCfg) const {
    BuildLaunchConfig(app.nodeId, app.dnsMode, app.syncHandshake, app.autoTree, app.id, outCfg);
    outCfg.udpMode = app.udpMode.empty() ? "block_quic" : app.udpMode;
    outCfg.routeProcesses = JoinRulesCsv(app.routeProcesses);
    outCfg.directProcesses = JoinRulesCsv(app.directProcesses);
    outCfg.routeDomains = JoinRulesCsv(app.routeDomains);
    outCfg.directDomains = JoinRulesCsv(app.directDomains);
}

int Backend::TestSingleUpstream(const UpstreamNode& node, const std::string& checkUrl) {
    size_t colon = node.addr.rfind(':');
    if (colon == std::string::npos) return -2;
    std::string ip = node.addr.substr(0, colon);
    int port = atoi(node.addr.substr(colon + 1).c_str());
    if (ip.empty() || port <= 0) return -2;

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -2;

    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);

    sockaddr_in sa = {};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((u_short)port);
    if (inet_pton(AF_INET, ip.c_str(), &sa.sin_addr) != 1) {
        closesocket(s);
        return -2;
    }

    ULONGLONG t0 = GetTickCount64();
    connect(s, (sockaddr*)&sa, sizeof(sa));

    fd_set wfds, efds;
    FD_ZERO(&wfds); FD_ZERO(&efds);
    FD_SET(s, &wfds); FD_SET(s, &efds);
    timeval tv = { 2, 500000 };
    int sel = select(0, NULL, &wfds, &efds, &tv);
    if (sel <= 0 || FD_ISSET(s, &efds)) {
        closesocket(s);
        return -2;
    }

    int err = 0; int errLen = sizeof(err);
    getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&err, &errLen);
    if (err != 0) {
        closesocket(s);
        return -2;
    }

    if (checkUrl.rfind("http://", 0) == 0) {
        u_long blk = 0;
        ioctlsocket(s, FIONBIO, &blk);
        DWORD timeoutMs = 2500;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeoutMs, sizeof(timeoutMs));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeoutMs, sizeof(timeoutMs));

        std::string rest = checkUrl.substr(7);
        size_t slash = rest.find('/');
        std::string hostPort = (slash == std::string::npos) ? rest : rest.substr(0, slash);
        std::string path = (slash == std::string::npos) ? "/" : rest.substr(slash);

        std::string host = hostPort;
        int targetPort = 80;
        size_t hpColon = hostPort.rfind(':');
        if (hpColon != std::string::npos) {
            host = hostPort.substr(0, hpColon);
            targetPort = atoi(hostPort.substr(hpColon + 1).c_str());
        }

        std::string req;
        if (_stricmp(node.type.c_str(), "SOCKS5") == 0) {
            std::string serr;
            if (!Socks5TunnelHandshake(s, host, targetPort, node.username, node.password, serr)) {
                closesocket(s);
                return -2;
            }
            req = "GET " + path + " HTTP/1.1\r\nHost: " + hostPort + "\r\nConnection: close\r\n\r\n";
        } else {
            std::string authHdr;
            if (!node.username.empty() || !node.password.empty()) {
                authHdr = "Proxy-Authorization: Basic " + Base64EncodeAscii(node.username + ":" + node.password) + "\r\n";
            }
            req = "GET " + checkUrl + " HTTP/1.1\r\nHost: " + hostPort + "\r\n" + authHdr + "Proxy-Connection: close\r\nConnection: close\r\n\r\n";
        }

        if (send(s, req.c_str(), (int)req.size(), 0) > 0) {
            char rbuf[256];
            int rn = recv(s, rbuf, sizeof(rbuf) - 1, 0);
            closesocket(s);
            if (rn > 0) {
                return (int)(GetTickCount64() - t0);
            }
            return -2;
        }
        closesocket(s);
        return -2;
    }

    closesocket(s);
    return (int)(GetTickCount64() - t0);
}

void Backend::RunAutoChecksIfDue() {
    static std::atomic<bool> s_checking{ false };
    if (s_checking.load()) return;

    int intervalSec = 0;
    std::string checkUrl;
    std::vector<UpstreamNode> targets;
    ULONGLONG now = GetTickCount64();
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        intervalSec = m_settings.checkIntervalSec;
        if (intervalSec <= 0) return;
        if (m_lastAutoCheckTick != 0 && (now - m_lastAutoCheckTick) < (ULONGLONG)intervalSec * 1000ULL) {
            return;
        }
        m_lastAutoCheckTick = now;
        checkUrl = m_settings.checkUrl;
        for (const auto& u : m_upstreams) {
            if (u.active || u.autoCheck) {
                targets.push_back(u);
            }
        }
    }
    if (targets.empty()) return;

    if (!m_running) return;
    s_checking.store(true);
    {
        std::lock_guard<std::mutex> lk(m_bgMutex);
        ++m_bgTasks;
    }
    auto finishTask = [this]() {
        s_checking.store(false);
        std::lock_guard<std::mutex> lk(m_bgMutex);
        --m_bgTasks;
        m_bgCv.notify_all();
    };
    try {
        std::thread([this, targets, checkUrl, finishTask]() {
            try {
                for (const auto& node : targets) {
                    if (!m_running) break;
                    int lat = TestSingleUpstream(node, checkUrl);
                    std::string ts = CurrentTimeHMS();
                    std::lock_guard<std::mutex> lock(m_mutex);
                    for (auto& u : m_upstreams) {
                        if (u.id == node.id) {
                            u.latencyMs = lat;
                            u.lastCheck = ts;
                            break;
                        }
                    }
                }
            } catch (...) {
            }
            finishTask();
        }).detach();
    } catch (...) {
        finishTask();  // thread creation failed; don't leave s_checking stuck
    }
}

json Backend::BuildTargetsJson(const std::vector<RunningProcessItem>& running) {
    // Map lowercase exe path -> list of running PIDs & injected count
    struct PathMatchInfo {
        std::vector<DWORD> pids;
        std::vector<DWORD> injectedPids;
    };
    std::map<std::wstring, PathMatchInfo> byPath;
    // Name matching is a display-only fallback for processes whose image path
    // cannot be read (e.g. elevated). It never drives terminate/inject.
    std::map<std::wstring, PathMatchInfo> byNameUnreadable;

    for (const auto& p : running) {
        if (!p.fullPath.empty()) {
            auto& info = byPath[NormalizePathKey(p.fullPath)];
            info.pids.push_back(p.pid);
            if (p.injected) info.injectedPids.push_back(p.pid);
        } else {
            auto& info = byNameUnreadable[NormalizePathKey(p.name)];
            info.pids.push_back(p.pid);
            if (p.injected) info.injectedPids.push_back(p.pid);
        }
    }

    struct TargetRow {
        TargetApp app;
        const PathMatchInfo* info = nullptr;
        uint64_t up = 0, down = 0;
        int conns = 0;
    };
    std::vector<TargetRow> rows;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        rows.reserve(m_targets.size());
        for (const auto& t : m_targets) {
            TargetRow row;
            row.app = t;
            auto itP = byPath.find(NormalizePathKeyUtf8(t.path));
            if (itP != byPath.end()) row.info = &itP->second;
            else {
                auto itN = byNameUnreadable.find(NormalizePathKey(GetFileNameFromPath(Utf8ToWide(t.path))));
                if (itN != byNameUnreadable.end()) row.info = &itN->second;
            }
            if (row.info) {
                for (DWORD pid : row.info->injectedPids) {
                    auto st = m_liveStats.find(pid);
                    if (st != m_liveStats.end()) {
                        row.up += st->second.up;
                        row.down += st->second.down;
                        row.conns += st->second.conns;
                    }
                }
            }
            rows.push_back(std::move(row));
        }
    }

    // Icon extraction touches the shell / disk: do it outside m_mutex.
    json arr = json::array();
    for (const auto& row : rows) {
        const TargetApp& t = row.app;
        json pidsArr = json::array();
        json injArr = json::array();
        if (row.info) {
            for (DWORD pid : row.info->pids) pidsArr.push_back(pid);
            for (DWORD pid : row.info->injectedPids) injArr.push_back(pid);
        }
        const uint64_t up = row.up, down = row.down;
        const int conns = row.conns;

        std::string iconUri = ExtractIconDataUri(Utf8ToWide(t.path));
        arr.push_back({
            {"id", t.id},
            {"name", t.name},
            {"path", t.path},
            {"args", t.args},
            {"nodeId", t.nodeId},
            {"dnsMode", t.dnsMode},
            {"syncHandshake", t.syncHandshake},
            {"autoTree", t.autoTree},
            {"autoLaunch", t.autoLaunch},
            {"udpMode", t.udpMode},
            {"routeProcesses", t.routeProcesses},
            {"directProcesses", t.directProcesses},
            {"routeDomains", t.routeDomains},
            {"directDomains", t.directDomains},
            {"icon", iconUri},
            {"runningPids", pidsArr},
            {"injectedPids", injArr},
            {"up", up},
            {"down", down},
            {"conns", conns}
        });
    }
    return arr;
}

json Backend::BuildProcessListJson(bool injectedOnly) {
    auto running = EnumerateProcessesDetailed();
    // Resolve icons before taking m_mutex (shell / disk I/O).
    std::vector<std::string> icons(running.size());
    for (size_t i = 0; i < running.size(); ++i) {
        const auto& p = running[i];
        if (injectedOnly && !p.injected) continue;
        if (!p.fullPath.empty()) icons[i] = ExtractIconDataUri(p.fullPath);
    }
    std::lock_guard<std::mutex> lock(m_mutex);

    json arr = json::array();
    for (size_t i = 0; i < running.size(); ++i) {
        const auto& p = running[i];
        if (injectedOnly && !p.injected) continue;
        ProcessLiveStats st;
        auto it = m_liveStats.find(p.pid);
        if (it != m_liveStats.end()) st = it->second;

        arr.push_back({
            {"pid", p.pid},
            {"ppid", p.parentPid},
            {"name", WideToUtf8(p.name)},
            {"path", WideToUtf8(p.fullPath)},
            {"windowTitle", WideToUtf8(p.windowTitle)},
            {"arch", p.is64Bit ? "x64" : "x86"},
            {"injected", p.injected},
            {"up", st.up},
            {"down", st.down},
            {"latency", st.latency},
            {"conns", st.conns},
            {"node", st.node},
            {"dns", st.dns},
            {"icon", icons[i]}
        });
    }
    return arr;
}

json Backend::BuildDashboardState(const std::vector<DWORD>& changed) {
    DashboardInterest interest;
    interest.changed.insert(changed.begin(), changed.end());
    // G-08: revision is taken at the *earliest* read, so every field in this
    // state was read after `rev` was assigned. The UI drops any state whose rev
    // is lower than the one it already shows (e.g. a slow tick arriving after
    // a mutation's response).
    uint64_t rev = 0;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        rev = ++m_stateRev;
        for (const auto& t : m_targets) {
            auto name = GetFileNameFromPath(Utf8ToWide(t.path));
            std::transform(name.begin(), name.end(), name.begin(), ::towlower);
            interest.names.insert(std::move(name));
        }
        interest.terminals.insert(m_terminalPids.begin(), m_terminalPids.end());
        for (const auto& st : m_liveStats) interest.heartbeats.insert(st.first);
    }
    std::vector<RunningProcessItem> running;
    {
        // RPC and telemetry can refresh concurrently. Never hold m_mutex during OS queries.
        std::lock_guard<std::mutex> scan(m_dashboardScanMutex);
        running = EnumerateDashboardProcesses(interest, m_dashboardCache);
    }

    uint64_t totalUp = 0, totalDown = 0;
    int totalConns = 0, injectedCount = 0;
    int latSum = 0, latCount = 0;

    std::map<DWORD, std::string> injectedIcons;
    for (const auto& p : running) {
        if (p.injected && !p.fullPath.empty()) injectedIcons[p.pid] = ExtractIconDataUri(p.fullPath);
    }

    json injectedProcs = json::array();
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const auto& p : running) {
            if (!p.injected) continue;
            injectedCount++;
            ProcessLiveStats st;
            auto it = m_liveStats.find(p.pid);
            if (it != m_liveStats.end()) {
                st = it->second;
                totalUp += st.up;
                totalDown += st.down;
                totalConns += st.conns;
                if (st.latency >= 0) {
                    latSum += st.latency;
                    latCount++;
                }
            }
            injectedProcs.push_back({
                {"pid", p.pid},
                {"createdMs", FileTimeToUnixMs(p.creationTicks)},
                {"name", WideToUtf8(p.name)},
                {"path", WideToUtf8(p.fullPath)},
                {"arch", p.is64Bit ? "x64" : "x86"},
                {"up", st.up},
                {"down", st.down},
                {"latency", st.latency},
                {"conns", st.conns},
                {"node", st.node},
                {"dns", st.dns},
                {"icon", injectedIcons[p.pid]}
            });
        }
    }

    json targetsJson = BuildTargetsJson(running);

    std::lock_guard<std::mutex> lock(m_mutex);
    json upArr = json::array();
    json activeNode = nullptr;
    for (const auto& u : m_upstreams) {
        json obj = {
            {"id", u.id},
            {"name", u.name},
            {"type", u.type},
            {"addr", u.addr},
            {"username", u.username},
            // G-10: never ship the plaintext password to the WebView.
            {"hasPassword", !u.password.empty()},
            {"autoCheck", u.autoCheck},
            {"active", u.active},
            {"builtin", u.builtin},
            {"latencyMs", u.latencyMs},
            {"lastCheck", u.lastCheck}
        };
        if (u.active) activeNode = obj;
        upArr.push_back(std::move(obj));
    }

    json tpArr = json::array();
    uint64_t peakBps = 0;
    for (const auto& pt : m_throughput) {
        uint64_t tot = pt.upBytesPerSec + pt.downBytesPerSec;
        if (tot > peakBps) peakBps = tot;
        tpArr.push_back({
            {"label", pt.label},
            {"up", pt.upBytesPerSec},
            {"down", pt.downBytesPerSec},
            {"total", tot}
        });
    }

    json logsArr = json::array();
    for (const auto& l : m_logs) {
        logsArr.push_back({
            {"seq", l.seq},
            {"receivedMs", l.receivedMs},
            {"time", l.time},
            {"tag", l.tag},
            {"text", l.text}
        });
    }

    json dnsArr = json::array();
    for (const auto& d : m_dnsLogs) {
        dnsArr.push_back({
            {"time", d.time},
            {"domain", d.domain},
            {"ips", d.ips},
            {"kind", d.kind}
        });
    }

    json grpArr = json::array();
    for (const auto& g : m_groups) {
        grpArr.push_back({
            {"id", g.id},
            {"name", g.name},
            {"targetIds", g.targetIds}
        });
    }

    // Prune dead terminal PIDs and build live terminals snapshot
    json termArr = json::array();
    std::vector<DWORD> aliveTerms;
    for (DWORD tpid : m_terminalPids) {
        // A concurrent launch after the scan started must survive this snapshot.
        if (!interest.terminals.count(tpid)) {
            aliveTerms.push_back(tpid);
            continue;
        }
        for (const auto& p : running) {
            if (p.pid == tpid) {
                aliveTerms.push_back(tpid);
                ProcessLiveStats st;
                auto it = m_liveStats.find(tpid);
                if (it != m_liveStats.end()) st = it->second;
                termArr.push_back({
                    {"pid", p.pid},
                    {"name", WideToUtf8(p.name)},
                    {"injected", p.injected},
                    {"up", st.up},
                    {"down", st.down},
                    {"conns", st.conns}
                });
                break;
            }
        }
    }
    m_terminalPids = std::move(aliveTerms);

#ifndef GHOST_APP_VERSION
#define GHOST_APP_VERSION "1.0.0"
#endif
#ifndef GHOST_UPDATE_REPO
#define GHOST_UPDATE_REPO "deepseek-io/ghost-proxifier"
#endif

    ServiceStatusInfo svcInfo = QueryWatchdogServiceStatus();

    return {
        {"rev", rev},
        {"version", std::string(GHOST_APP_VERSION) + "-gui"},
        {"service", {
            {"installed", svcInfo.installed},
            {"running", svcInfo.running},
            {"brokerConnected", svcInfo.brokerConnected}
        }},
#ifdef GHOST_ENABLE_OFFICIAL_IMPORT
        {"edition", "pro"},
        {"features", { {"officialImport", true} }},
#else
        {"edition", "standard"},
        {"features", { {"officialImport", false} }},
#endif
        {"logPort", m_logPort},
        {"dns", {
            {"enabled", m_dns.enabled},
            {"server", m_dns.server},
            {"port", m_dns.port},
            {"blockDoh", m_dns.blockDoh}
        }},
        {"settings", {
            {"language", m_settings.language},
            {"checkUrl", m_settings.checkUrl},
            {"checkIntervalSec", m_settings.checkIntervalSec},
            {"logLevel", m_settings.logLevel},
            {"minimizeToTray", m_settings.minimizeToTray},
            {"strictDns", m_settings.strictDns},
            {"onboardingDone", m_settings.onboardingDone},
            {"autoStart", [&]() { std::wstring v; return QueryWindowsAutoStart(v); }()}
        }},
        {"upstreams", upArr},
        {"activeUpstream", activeNode},
        {"targets", targetsJson},
        {"groups", grpArr},
        {"terminals", termArr},
        {"injectedProcesses", injectedProcs},
        {"summary", {
            {"injectedCount", injectedCount},
            {"totalUp", totalUp},
            {"totalDown", totalDown},
            {"totalConns", totalConns},
            {"avgLatency", latCount > 0 ? (latSum / latCount) : -1},
            {"peakBps", peakBps}
        }},
        {"throughput", tpArr},
        {"logs", logsArr},
        {"dnsLogs", dnsArr}
    };
}

json Backend::ResolveDroppedPaths(const std::vector<std::wstring>& paths) {
    json items = json::array();
    for (const auto& p : paths) {
        std::wstring ext;
        size_t dot = p.find_last_of(L'.');
        if (dot != std::wstring::npos) {
            ext = p.substr(dot);
            std::transform(ext.begin(), ext.end(), ext.begin(), ::towlower);
        }

        std::wstring finalExe = p;
        std::wstring finalArgs;
        if (ext == L".lnk") {
            ResolvedShortcut rs = ResolveWindowsShortcut(p);
            if (!rs.ok) continue;
            finalExe = rs.targetPath;
            finalArgs = rs.args;
        } else if (ext != L".exe" && ext != L".bat" && ext != L".cmd") {
            continue;
        }

        items.push_back({
            {"name", WideToUtf8(GetFileNameFromPath(finalExe))},
            {"path", WideToUtf8(finalExe)},
            {"args", WideToUtf8(finalArgs)}
        });
    }
    return items;
}

json Backend::HandleRpc(const std::string& method, const json& params) {
    if (method == "state/get") {
        return { {"ok", true}, {"data", BuildDashboardState()} };
    }

    if (method == "processes/list") {
        bool injectedOnly = params.value("injectedOnly", false);
        return { {"ok", true}, {"data", BuildProcessListJson(injectedOnly)} };
    }

    if (method == "targets/pickFile") {
        std::wstring picked = ShowOpenTargetFileDialog(m_mainHwnd);
        if (picked.empty()) {
            return { {"ok", true}, {"cancelled", true} };
        }
        json resolved = ResolveDroppedPaths({ picked });
        if (resolved.empty()) {
            return { {"ok", false}, {"error", "Unsupported file or invalid shortcut"} };
        }
        return { {"ok", true}, {"cancelled", false}, {"item", resolved[0]} };
    }

    if (method == "targets/scanApps") {
        auto scanned = ScanInstalledApps();
        std::set<std::string> existingKeys;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const auto& t : m_targets) {
                existingKeys.insert(ToLowerAscii(t.path) + "|" + ToLowerAscii(t.args));
            }
        }
        json items = json::array();
        for (const auto& app : scanned) {
            std::string key = ToLowerAscii(app.path) + "|" + ToLowerAscii(app.args);
            items.push_back({
                {"name", app.name},
                {"path", app.path},
                {"args", app.args},
                {"source", app.source},
                {"icon", app.icon},
                {"alreadyAdded", existingKeys.find(key) != existingKeys.end()}
            });
        }
        return { {"ok", true}, {"items", items} };
    }

    if (method == "targets/addBatch") {
        if (!params.contains("items") || !params["items"].is_array()) {
            return { {"ok", false}, {"error", "items array is required"} };
        }
        int addedCount = 0;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            std::set<std::string> existingKeys;
            for (const auto& t : m_targets) {
                existingKeys.insert(ToLowerAscii(t.path) + "|" + ToLowerAscii(t.args));
            }
            for (const auto& raw : params["items"]) {
                std::string path = raw.value("path", "");
                if (path.empty()) continue;
                std::string args = raw.value("args", "");
                std::string key = ToLowerAscii(path) + "|" + ToLowerAscii(args);
                if (existingKeys.find(key) != existingKeys.end()) continue;

                TargetApp app;
                app.id = GenerateShortId("app");
                app.path = path;
                app.args = args;
                app.name = raw.value("name", "");
                if (app.name.empty()) {
                    app.name = WideToUtf8(GetFileNameFromPath(Utf8ToWide(path)));
                }
                app.nodeId = raw.value("nodeId", "");
                app.dnsMode = raw.value("dnsMode", m_dns.enabled ? "dot" : "system");
                app.syncHandshake = raw.value("syncHandshake", false);
                app.autoTree = raw.value("autoTree", true);
                {
                    std::string um = ToLowerAscii(raw.value("udpMode", std::string("block_quic")));
                    app.udpMode = (um == "socks5_udp" || um == "direct") ? um : "block_quic";
                }
                app.routeProcesses = ParseRuleArrayOrString(raw, "routeProcesses");
                app.directProcesses = ParseRuleArrayOrString(raw, "directProcesses");
                app.routeDomains = ParseRuleArrayOrString(raw, "routeDomains");
                app.directDomains = ParseRuleArrayOrString(raw, "directDomains");
                existingKeys.insert(key);
                m_targets.push_back(std::move(app));
                addedCount++;
            }
        }
        if (addedCount > 0) SaveConfig();
        return { {"ok", true}, {"added", addedCount}, {"state", BuildDashboardState()} };
    }

    if (method == "targets/add") {
        std::string path = params.value("path", "");
        if (path.empty()) return { {"ok", false}, {"error", "Target path is required"} };

        TargetApp app;
        app.id = GenerateShortId("app");
        app.path = path;
        app.name = params.value("name", "");
        if (app.name.empty()) {
            app.name = WideToUtf8(GetFileNameFromPath(Utf8ToWide(path)));
        }
        app.args = params.value("args", "");
        app.nodeId = params.value("nodeId", "");
        app.dnsMode = params.value("dnsMode", "dot");
        app.syncHandshake = params.value("syncHandshake", false);
        app.autoTree = params.value("autoTree", true);
        app.autoLaunch = params.value("autoLaunch", false);
        {
            std::string um = ToLowerAscii(params.value("udpMode", std::string("block_quic")));
            app.udpMode = (um == "socks5_udp" || um == "direct") ? um : "block_quic";
        }
        app.routeProcesses = ParseRuleArrayOrString(params, "routeProcesses");
        app.directProcesses = ParseRuleArrayOrString(params, "directProcesses");
        app.routeDomains = ParseRuleArrayOrString(params, "routeDomains");
        app.directDomains = ParseRuleArrayOrString(params, "directDomains");

        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_targets.push_back(app);
        }
        SaveConfig();

        bool launchNow = params.value("launchNow", false);
        if (launchNow) {
            return HandleRpc("targets/launch", { {"id", app.id} });
        }
        return { {"ok", true}, {"id", app.id}, {"state", BuildDashboardState()} };
    }

    if (method == "targets/update") {
        std::string id = params.value("id", "");
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto& t : m_targets) {
                if (t.id == id) {
                    if (params.contains("name")) t.name = params.value("name", t.name);
                    if (params.contains("args")) t.args = params.value("args", t.args);
                    if (params.contains("nodeId")) t.nodeId = params.value("nodeId", t.nodeId);
                    if (params.contains("dnsMode")) t.dnsMode = params.value("dnsMode", t.dnsMode);
                    if (params.contains("syncHandshake")) t.syncHandshake = params.value("syncHandshake", t.syncHandshake);
                    if (params.contains("autoTree")) t.autoTree = params.value("autoTree", t.autoTree);
                    if (params.contains("autoLaunch")) t.autoLaunch = params.value("autoLaunch", t.autoLaunch);
                    if (params.contains("udpMode")) {
                        std::string um = ToLowerAscii(params.value("udpMode", t.udpMode));
                        t.udpMode = (um == "socks5_udp" || um == "direct") ? um : "block_quic";
                    }
                    if (params.contains("routeProcesses"))  t.routeProcesses  = ParseRuleArrayOrString(params, "routeProcesses");
                    if (params.contains("directProcesses")) t.directProcesses = ParseRuleArrayOrString(params, "directProcesses");
                    if (params.contains("routeDomains"))    t.routeDomains    = ParseRuleArrayOrString(params, "routeDomains");
                    if (params.contains("directDomains"))   t.directDomains   = ParseRuleArrayOrString(params, "directDomains");
                    found = true;
                    break;
                }
            }
        }
        if (!found) return { {"ok", false}, {"error", "Target not found"} };
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "targets/remove") {
        std::string id = params.value("id", "");
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_targets.erase(
                std::remove_if(m_targets.begin(), m_targets.end(),
                    [&id](const TargetApp& t) { return t.id == id; }),
                m_targets.end());
            for (auto& g : m_groups) {
                g.targetIds.erase(
                    std::remove(g.targetIds.begin(), g.targetIds.end(), id),
                    g.targetIds.end());
            }
            m_groups.erase(
                std::remove_if(m_groups.begin(), m_groups.end(),
                    [](const CardGroup& g) { return g.targetIds.empty(); }),
                m_groups.end());
        }
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "groups/create") {
        std::string name = params.value("name", "新建卡片组");
        std::vector<std::string> ids;
        if (params.contains("targetIds") && params["targetIds"].is_array()) {
            for (const auto& tid : params["targetIds"]) {
                if (tid.is_string()) ids.push_back(tid.get<std::string>());
            }
        }
        if (ids.empty()) return { {"ok", false}, {"error", "targetIds cannot be empty"} };

        std::string newId = GenerateShortId("grp");
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto& g : m_groups) {
                for (const auto& tid : ids) {
                    g.targetIds.erase(
                        std::remove(g.targetIds.begin(), g.targetIds.end(), tid),
                        g.targetIds.end());
                }
            }
            m_groups.erase(
                std::remove_if(m_groups.begin(), m_groups.end(),
                    [](const CardGroup& g) { return g.targetIds.empty(); }),
                m_groups.end());

            CardGroup grp;
            grp.id = newId;
            grp.name = name;
            grp.targetIds = std::move(ids);
            m_groups.push_back(std::move(grp));
        }
        SaveConfig();
        return { {"ok", true}, {"id", newId}, {"state", BuildDashboardState()} };
    }

    if (method == "groups/addMember") {
        std::string groupId = params.value("groupId", "");
        std::string targetId = params.value("targetId", "");
        if (groupId.empty() || targetId.empty()) {
            return { {"ok", false}, {"error", "groupId and targetId are required"} };
        }
        bool added = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto& g : m_groups) {
                g.targetIds.erase(
                    std::remove(g.targetIds.begin(), g.targetIds.end(), targetId),
                    g.targetIds.end());
            }
            for (auto& g : m_groups) {
                if (g.id == groupId) {
                    g.targetIds.push_back(targetId);
                    added = true;
                    break;
                }
            }
            m_groups.erase(
                std::remove_if(m_groups.begin(), m_groups.end(),
                    [](const CardGroup& g) { return g.targetIds.empty(); }),
                m_groups.end());
        }
        if (!added) return { {"ok", false}, {"error", "Group not found"} };
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "groups/removeMember") {
        std::string groupId = params.value("groupId", "");
        std::string targetId = params.value("targetId", "");
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto& g : m_groups) {
                if (g.id == groupId) {
                    g.targetIds.erase(
                        std::remove(g.targetIds.begin(), g.targetIds.end(), targetId),
                        g.targetIds.end());
                    break;
                }
            }
            m_groups.erase(
                std::remove_if(m_groups.begin(), m_groups.end(),
                    [](const CardGroup& g) { return g.targetIds.empty(); }),
                m_groups.end());
        }
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "groups/rename") {
        std::string id = params.value("id", "");
        std::string name = params.value("name", "");
        if (name.empty()) return { {"ok", false}, {"error", "Name is required"} };
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto& g : m_groups) {
                if (g.id == id) { g.name = name; found = true; break; }
            }
        }
        if (!found) return { {"ok", false}, {"error", "Group not found"} };
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "groups/dissolve") {
        std::string id = params.value("id", "");
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_groups.erase(
                std::remove_if(m_groups.begin(), m_groups.end(),
                    [&id](const CardGroup& g) { return g.id == id; }),
                m_groups.end());
        }
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "groups/launchAll") {
        std::string id = params.value("id", "");
        std::vector<std::string> memberIds;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const auto& g : m_groups) {
                if (g.id == id) { memberIds = g.targetIds; break; }
            }
        }
        if (memberIds.empty()) return { {"ok", false}, {"error", "Group not found or empty"} };
        int launched = 0;
        std::string lastErr;
        for (const auto& tid : memberIds) {
            json r = HandleRpc("targets/launch", { {"id", tid} });
            if (r.value("ok", false)) launched++;
            else lastErr = r.value("error", "");
        }
        return { {"ok", launched > 0}, {"launched", launched}, {"error", lastErr}, {"state", BuildDashboardState()} };
    }

    if (method == "groups/stopAll") {
        std::string id = params.value("id", "");
        std::vector<std::string> memberIds;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const auto& g : m_groups) {
                if (g.id == id) { memberIds = g.targetIds; break; }
            }
        }
        int killed = 0;
        for (const auto& tid : memberIds) {
            json r = HandleRpc("targets/stop", { {"id", tid} });
            killed += r.value("killed", 0);
        }
        return { {"ok", killed > 0}, {"killed", killed}, {"state", BuildDashboardState()} };
    }

    if (method == "terminals/stopAll") {
        std::vector<DWORD> pids;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            pids = m_terminalPids;
        }
        int killed = 0;
        std::string err;
        for (DWORD p : pids) {
            if (TerminateProcessByPid(p, err)) killed++;
        }
        return { {"ok", killed > 0}, {"killed", killed}, {"state", BuildDashboardState()} };
    }

    if (method == "targets/pinTop") {
        std::string id = params.value("id", "");
        bool moved = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (size_t i = 0; i < m_targets.size(); ++i) {
                if (m_targets[i].id == id) {
                    if (i > 0) {
                        TargetApp item = std::move(m_targets[i]);
                        m_targets.erase(m_targets.begin() + i);
                        m_targets.insert(m_targets.begin(), std::move(item));
                    }
                    moved = true;
                    break;
                }
            }
        }
        if (!moved) return { {"ok", false}, {"error", "Target not found"} };
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "diagnostics/run") {
        json checks = json::array();
        std::wstring exeDir = GetExeDirectory();

        UpstreamNode activeNode = FindUpstreamSnapshot("");
        std::string checkUrl;
        std::string dnsServer;
        int dnsPort = 53;
        bool dnsEnabled = true;
        bool isEn = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            checkUrl = m_settings.checkUrl;
            dnsServer = m_dns.server;
            dnsPort = m_dns.port;
            dnsEnabled = m_dns.enabled;
            isEn = (m_settings.language == "en");
        }

        // 1. Core binaries check
        const wchar_t* reqFiles[] = {
            L"ghost_core_x64.dll",
            L"ghost_core_x86.dll",
            L"ghost_launcher_x64.exe",
            L"ghost_launcher_x86.exe"
        };
        std::vector<std::string> missing;
        for (const wchar_t* fn : reqFiles) {
            if (GetFileAttributesW((exeDir + fn).c_str()) == INVALID_FILE_ATTRIBUTES) {
                missing.push_back(WideToUtf8(fn));
            }
        }
        std::string missingMsg;
        for (size_t i = 0; i < missing.size(); ++i) {
            if (i > 0) missingMsg += ", ";
            missingMsg += missing[i];
        }
        checks.push_back({
            {"name", isEn ? "Core Injection Components" : "核心注入组件完整性"},
            {"ok", missing.empty()},
            {"ms", 0},
            {"detail", missing.empty()
                ? (isEn ? "x64 / x86 core DLLs & launchers ready" : "x64 / x86 核心 DLL 与 Launcher 均已就绪")
                : ((isEn ? "Missing files: " : "缺失文件: ") + missingMsg)}
        });

        // 2. Upstream TCP connect check
        int tcpLat = TestSingleUpstream(activeNode, "");
        checks.push_back({
            {"name", (isEn ? "Upstream TCP Port (" : "上游代理 TCP 端口连通 (") + activeNode.name + ")"},
            {"ok", tcpLat >= 0},
            {"ms", tcpLat >= 0 ? tcpLat : 0},
            {"detail", tcpLat >= 0
                ? ((isEn ? "Connected to " : "已连接 ") + activeNode.addr)
                : ((isEn ? "Cannot connect to " : "无法连接 ") + activeNode.addr + (isEn ? "; ensure your proxy client is running" : "，请确认代理客户端已启动"))}
        });

        // 3. Upstream HTTP/SOCKS5 proxy check
        int httpLat = (tcpLat >= 0) ? TestSingleUpstream(activeNode, checkUrl) : -2;
        checks.push_back({
            {"name", (isEn ? "Upstream " : "上游 ") + activeNode.type + (isEn ? " Forwarding Check" : " 代理转发测试")},
            {"ok", httpLat >= 0},
            {"ms", httpLat >= 0 ? httpLat : 0},
            {"detail", httpLat >= 0
                ? ((isEn ? "Probe request succeeded via " : "通过 ") + activeNode.addr + (isEn ? "" : " 请求检测地址成功"))
                : ((isEn ? "Probe request timed out or handshake/auth failed via " : "经由 ") + activeNode.addr + (isEn ? "" : " 请求检测地址超时或认证/握手失败"))}
        });

        // 4. Proxy DNS-over-TCP tunnel check (HTTP CONNECT or SOCKS5 CONNECT to dnsServer:dnsPort)
        bool dnsOk = false;
        int dnsMs = 0;
        std::string dnsDetail;
        if (!dnsEnabled) {
            dnsOk = true;
            dnsDetail = isEn ? "Using direct system DNS (proxy DNS tunnel disabled)" : "当前配置为系统直连 DNS（未开启代理隧道解析）";
        } else if (tcpLat < 0) {
            dnsDetail = isEn ? "Upstream proxy unreachable, skipped DNS tunnel check" : "上游代理未连通，跳过 DNS 隧道测试";
        } else {
            size_t colon = activeNode.addr.rfind(':');
            std::string ip = (colon != std::string::npos) ? activeNode.addr.substr(0, colon) : "";
            int port = (colon != std::string::npos) ? atoi(activeNode.addr.substr(colon + 1).c_str()) : 0;
            SOCKET ds = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (ds != INVALID_SOCKET) {
                DWORD timeoutMs = 3000;
                setsockopt(ds, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeoutMs, sizeof(timeoutMs));
                setsockopt(ds, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeoutMs, sizeof(timeoutMs));
                sockaddr_in sa = {};
                sa.sin_family = AF_INET;
                sa.sin_port = htons((u_short)port);
                ULONGLONG t0 = GetTickCount64();
                if (inet_pton(AF_INET, ip.c_str(), &sa.sin_addr) == 1 &&
                    connect(ds, (sockaddr*)&sa, sizeof(sa)) == 0) {
                    bool tunnelReady = false;
                    if (_stricmp(activeNode.type.c_str(), "SOCKS5") == 0) {
                        std::string serr;
                        tunnelReady = Socks5TunnelHandshake(ds, dnsServer, dnsPort, activeNode.username, activeNode.password, serr);
                        if (!tunnelReady) dnsDetail = isEn ? ("SOCKS5 tunnel handshake failed: " + serr) : serr;
                    } else {
                        std::string authHdr;
                        if (!activeNode.username.empty() || !activeNode.password.empty()) {
                            authHdr = "Proxy-Authorization: Basic " + Base64EncodeAscii(activeNode.username + ":" + activeNode.password) + "\r\n";
                        }
                        std::string connectReq = "CONNECT " + dnsServer + ":" + std::to_string(dnsPort) +
                            " HTTP/1.1\r\nHost: " + dnsServer + ":" + std::to_string(dnsPort) + "\r\n" + authHdr + "\r\n";
                        send(ds, connectReq.c_str(), (int)connectReq.size(), 0);
                        char hbuf[512] = {};
                        int hn = recv(ds, hbuf, sizeof(hbuf) - 1, 0);
                        tunnelReady = (hn > 0 && std::string(hbuf, hn).find(" 200 ") != std::string::npos);
                        if (!tunnelReady) dnsDetail = (isEn ? "Upstream proxy rejected CONNECT " : "上游代理拒绝 CONNECT ") + dnsServer + ":" + std::to_string(dnsPort);
                    }

                    if (tunnelReady) {
                        const unsigned char dnsPkt[] = {
                            0x00, 0x20,
                            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                            0x03, 'w', 'w', 'w',
                            0x06, 'g', 'o', 'o', 'g', 'l', 'e',
                            0x03, 'c', 'o', 'm', 0x00,
                            0x00, 0x01, 0x00, 0x01
                        };
                        send(ds, (const char*)dnsPkt, sizeof(dnsPkt), 0);
                        unsigned char rbuf[512] = {};
                        int rn = recv(ds, (char*)rbuf, sizeof(rbuf), 0);
                        dnsMs = (int)(GetTickCount64() - t0);
                        if (rn >= 14) {
                            int ansCount = (rbuf[8] << 8) | rbuf[9];
                            dnsOk = true;
                            dnsDetail = isEn
                                ? ("Resolved via " + activeNode.type + " tunnel to " + dnsServer + ":" + std::to_string(dnsPort) + " (" + std::to_string(ansCount) + " records)")
                                : ("通过 " + activeNode.type + " 隧道解析 " + dnsServer + ":" + std::to_string(dnsPort) + " 成功（返回 " + std::to_string(ansCount) + " 条记录）");
                        } else {
                            dnsDetail = isEn ? "Tunnel open, but remote DNS did not respond" : "代理隧道已建立，但远程 DNS 无响应";
                        }
                    }
                } else {
                    dnsDetail = isEn ? "Failed to connect to upstream proxy" : "连接上游代理失败";
                }
                closesocket(ds);
            }
        }
        checks.push_back({
            {"name", isEn ? "Proxy DNS Tunnel Check" : "代理 DNS 隧道解析测试"},
            {"ok", dnsOk},
            {"ms", dnsMs},
            {"detail", dnsDetail}
        });

        return { {"ok", true}, {"checks", checks} };
    }

    if (method == "targets/launch") {
        std::string id = params.value("id", "");
        TargetApp app;
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const auto& t : m_targets) {
                if (t.id == id) { app = t; found = true; break; }
            }
        }
        if (!found) return { {"ok", false}, {"error", "Target not found"} };

        ProxyLaunchConfig lcfg;
        BuildLaunchConfigForTarget(app, lcfg);

        DWORD pid = 0;
        std::string err;
        if (!LaunchProcessSuspendedAndInject(Utf8ToWide(app.path), Utf8ToWide(app.args), lcfg, pid, err)) {
            return { {"ok", false}, {"error", err} };
        }

        if (app.autoTree && pid > 0) {
            ULONGLONG rootCreation = 0;
            GetProcessCreationTimeTicks(pid, rootCreation);
            std::lock_guard<std::mutex> lock(m_mutex);
            WatchedRoot wr;
            wr.rootPid = pid;
            wr.targetId = app.id;
            wr.knownPids[pid] = rootCreation;
            m_watchedRoots.push_back(std::move(wr));
        }

        AppendLogLine("[Launch] Started & injected " + app.name + " (PID " + std::to_string(pid) + ") via " + lcfg.nodeName);
        return { {"ok", true}, {"pid", pid}, {"state", BuildDashboardState({pid})} };
    }

    if (method == "targets/injectRunning") {
        std::string id = params.value("id", "");
        TargetApp app;
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const auto& t : m_targets) {
                if (t.id == id) { app = t; found = true; break; }
            }
        }
        if (!found) return { {"ok", false}, {"error", "Target not found"} };

        ProxyLaunchConfig lcfg;
        BuildLaunchConfigForTarget(app, lcfg);

        const std::wstring targetKey = NormalizePathKeyUtf8(app.path);
        auto procs = EnumerateProcessesDetailed();
        std::vector<DWORD> changed;
        std::string lastErr;
        bool elevAttempted = false;
        for (const auto& p : procs) {
            if (ProcessMatchesPath(p, targetKey) && !p.injected) {
                bool allowElev = !elevAttempted;
                if (InjectProcessByPid(p.pid, lcfg, lastErr, allowElev)) {
                    changed.push_back(p.pid);
                } else if (allowElev) {
                    elevAttempted = true;
                }
            }
        }
        if (changed.empty()) {
            return { {"ok", false}, {"error", lastErr.empty() ? "No un-injected running instances found" : lastErr} };
        }
        return { {"ok", true}, {"count", changed.size()}, {"state", BuildDashboardState(changed)} };
    }

    if (method == "targets/stop") {
        std::string id = params.value("id", "");
        TargetApp app;
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const auto& t : m_targets) {
                if (t.id == id) { app = t; found = true; break; }
            }
        }
        if (!found) return { {"ok", false}, {"error", "Target not found"} };

        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_manualStopUntilMs[id] = GetTickCount64() + 5000ULL;
            m_updateGuards.erase(
                std::remove_if(m_updateGuards.begin(), m_updateGuards.end(),
                    [&](const UpdateGuardEntry& g) { return g.targetId == id; }),
                m_updateGuards.end());
            m_watchedRoots.erase(
                std::remove_if(m_watchedRoots.begin(), m_watchedRoots.end(),
                    [&](const WatchedRoot& w) { return w.targetId == id; }),
                m_watchedRoots.end());
        }

        const std::wstring targetKey = NormalizePathKeyUtf8(app.path);
        auto procs = EnumerateProcessesDetailed();
        int killed = 0;
        std::string err;
        for (const auto& p : procs) {
            if (ProcessMatchesPath(p, targetKey)) {
                if (TerminateProcessByPid(p.pid, err)) killed++;
            }
        }
        return { {"ok", killed > 0}, {"killed", killed}, {"error", err}, {"state", BuildDashboardState()} };
    }

    if (method == "targets/checkRunning") {
        std::string path = params.value("path", "");
        if (path.empty() || IsUwpTargetPath(path)) return { {"ok", true}, {"count", 0}, {"pids", json::array()} };
        const std::wstring targetKey = NormalizePathKeyUtf8(path);
        auto procs = EnumerateProcessesDetailed();
        json pids = json::array();
        for (const auto& p : procs) {
            if (ProcessMatchesPath(p, targetKey)) {
                pids.push_back(p.pid);
            }
        }
        return { {"ok", true}, {"count", (int)pids.size()}, {"pids", pids} };
    }

    if (method == "targets/stopByPath") {
        std::string path = params.value("path", "");
        if (path.empty()) return { {"ok", false}, {"error", "Target path is required"} };
        const std::wstring targetKey = NormalizePathKeyUtf8(path);
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_updateGuards.erase(
                std::remove_if(m_updateGuards.begin(), m_updateGuards.end(),
                    [&](const UpdateGuardEntry& g) { return g.targetPathKey == targetKey; }),
                m_updateGuards.end());
        }
        auto procs = EnumerateProcessesDetailed();
        int killed = 0;
        std::string err;
        for (const auto& p : procs) {
            if (ProcessMatchesPath(p, targetKey)) {
                if (TerminateProcessByPid(p.pid, err)) killed++;
            }
        }
        // Recount remaining instances
        Sleep(120);
        auto after = EnumerateProcessesDetailed();
        int remaining = 0;
        for (const auto& p : after) {
            if (ProcessMatchesPath(p, targetKey)) {
                remaining++;
            }
        }
        return { {"ok", killed > 0 || remaining == 0}, {"killed", killed}, {"remaining", remaining}, {"error", err}, {"state", BuildDashboardState()} };
    }

    if (method == "processes/inject") {
        DWORD pid = params.value("pid", (DWORD)0);
        bool tree = params.value("tree", false);
        if (pid == 0) return { {"ok", false}, {"error", "Invalid PID"} };

        ProxyLaunchConfig lcfg;
        BuildLaunchConfig("", "", false, false, "", lcfg);

        std::vector<DWORD> pids = { pid };
        if (tree) {
            auto children = CollectProcessTree(pid);
            pids.insert(pids.end(), children.begin(), children.end());
        }

        int okCount = 0;
        std::string lastErr;
        bool elevAttempted = false;
        for (DWORD p : pids) {
            if (!IsPidInjected(p)) {
                bool allowElev = !elevAttempted;
                if (InjectProcessByPid(p, lcfg, lastErr, allowElev)) {
                    okCount++;
                } else if (allowElev) {
                    elevAttempted = true;
                }
            } else {
                okCount++;
            }
        }
        return { {"ok", okCount > 0}, {"count", okCount}, {"error", lastErr}, {"state", BuildDashboardState(pids)} };
    }

    if (method == "processes/eject") {
        DWORD pid = params.value("pid", (DWORD)0);
        std::string err;
        bool ok = EjectProcessByPid(pid, err);
        return { {"ok", ok}, {"error", err}, {"state", BuildDashboardState({pid})} };
    }

    if (method == "processes/terminate") {
        DWORD pid = params.value("pid", (DWORD)0);
        std::string err;
        bool ok = TerminateProcessByPid(pid, err);
        return { {"ok", ok}, {"error", err}, {"state", BuildDashboardState()} };
    }

    if (method == "processes/openTerminal") {
        bool usePs = params.value("powershell", false);
        ProxyLaunchConfig lcfg;
        BuildLaunchConfig("", "", false, false, "", lcfg);
        DWORD pid = 0;
        std::string err;
        bool ok = LaunchProxyTerminal(usePs, lcfg, pid, err);
        if (ok) {
            if (pid > 0) {
                std::lock_guard<std::mutex> lock(m_mutex);
                m_terminalPids.push_back(pid);
            }
            AppendLogLine(std::string("[Terminal] Opened proxy ") + (usePs ? "PowerShell" : "CMD") + " (PID " + std::to_string(pid) + ")");
        }
        return { {"ok", ok}, {"pid", pid}, {"error", err}, {"state", BuildDashboardState({pid})} };
    }

    if (method == "upstream/add") {
        std::string name = params.value("name", "");
        std::string addr = params.value("addr", "");
        std::string type = params.value("type", "Mixed");
        if (name.empty() || addr.empty()) {
            return { {"ok", false}, {"error", "Name and address are required"} };
        }
        UpstreamNode node;
        node.id = GenerateShortId("node");
        node.name = name;
        node.addr = addr;
        node.type = type;
        node.username = params.value("username", "");
        node.password = params.value("password", "");
        node.autoCheck = params.value("autoCheck", false);
        node.active = params.value("active", false);
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (node.active) {
                for (auto& u : m_upstreams) u.active = false;
            }
            m_upstreams.push_back(std::move(node));
        }
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "upstream/update") {
        std::string id = params.value("id", "");
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto& u : m_upstreams) {
                if (u.id == id) {
                    if (params.contains("name")) u.name = params.value("name", u.name);
                    if (params.contains("addr")) u.addr = params.value("addr", u.addr);
                    if (params.contains("type")) u.type = params.value("type", u.type);
                    if (params.contains("username") && params["username"].is_string()) {
                        u.username = params["username"].get<std::string>();
                    }
                    // G-10: the UI no longer knows the stored password. An empty or
                    // missing value means "keep"; clearing the username means
                    // "no authentication" and drops the password with it.
                    if (params.contains("password") && params["password"].is_string() &&
                        !params["password"].get<std::string>().empty()) {
                        u.password = params["password"].get<std::string>();
                    }
                    if (u.username.empty()) u.password.clear();
                    if (params.contains("autoCheck")) u.autoCheck = params.value("autoCheck", u.autoCheck);
                    found = true;
                    break;
                }
            }
        }
        if (!found) return { {"ok", false}, {"error", "Upstream node not found"} };
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "upstream/remove") {
        std::string id = params.value("id", "");
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            bool wasActive = false;
            for (const auto& u : m_upstreams) {
                if (u.id == id) wasActive = u.active;
            }
            m_upstreams.erase(
                std::remove_if(m_upstreams.begin(), m_upstreams.end(),
                    [&id](const UpstreamNode& u) { return u.id == id; }),
                m_upstreams.end());
            if (wasActive && !m_upstreams.empty()) {
                m_upstreams.front().active = true;
            }
        }
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "upstream/use") {
        std::string id = params.value("id", "");
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto& u : m_upstreams) {
                if (u.id == id) {
                    u.active = true;
                    found = true;
                } else {
                    u.active = false;
                }
            }
        }
        if (!found) return { {"ok", false}, {"error", "Upstream node not found"} };
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "upstream/test" || method == "upstream/testAll") {
        std::string targetId = params.value("id", "");
        std::vector<UpstreamNode> toTest;
        std::string checkUrl;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            checkUrl = m_settings.checkUrl;
            for (const auto& u : m_upstreams) {
                if (method == "upstream/testAll" || u.id == targetId) {
                    toTest.push_back(u);
                }
            }
        }

        for (const auto& node : toTest) {
            int lat = TestSingleUpstream(node, checkUrl);
            std::string ts = CurrentTimeHMS();
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto& u : m_upstreams) {
                if (u.id == node.id) {
                    u.latencyMs = lat;
                    u.lastCheck = ts;
                    break;
                }
            }
        }
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "upstream/scanLocal") {
        struct LocalCandidate {
            const char* name;
            const char* type;
            const char* addr;
            int port;
        };
        static const LocalCandidate kCandidates[] = {
            {"Clash Verge Rev",   "Mixed",  "127.0.0.1:7897",  7897},
            {"Clash for Windows", "Mixed",  "127.0.0.1:7890",  7890},
            {"Clash (SOCKS)",     "SOCKS5", "127.0.0.1:7891",  7891},
            {"v2rayN (SOCKS5)",   "SOCKS5", "127.0.0.1:10808", 10808},
            {"v2rayN (HTTP)",     "Mixed",  "127.0.0.1:10809", 10809},
            {"v2rayN (Mixed)",    "Mixed",  "127.0.0.1:10807", 10807},
            {"NekoBox (SOCKS5)",  "SOCKS5", "127.0.0.1:2080",  2080},
            {"NekoBox (HTTP)",    "Mixed",  "127.0.0.1:2081",  2081},
            {"Local SOCKS5",      "SOCKS5", "127.0.0.1:1080",  1080},
            {"Local HTTP",        "Mixed",  "127.0.0.1:8080",  8080}
        };

        std::string checkUrl;
        std::set<std::string> existingAddrs;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            checkUrl = m_settings.checkUrl;
            for (const auto& u : m_upstreams) {
                existingAddrs.insert(ToLowerAscii(u.addr));
            }
        }

        const size_t n = sizeof(kCandidates) / sizeof(kCandidates[0]);
        struct ProbeResult {
            std::string name;
            std::string type;
            std::string addr;
            bool portOpen = false;
            int latencyMs = -2;
            bool alreadyAdded = false;
        };
        std::vector<ProbeResult> results(n);
        std::vector<std::thread> workers;
        workers.reserve(n);

        for (size_t i = 0; i < n; ++i) {
            workers.emplace_back([&, i]() {
                const auto& c = kCandidates[i];
                ProbeResult pr;
                pr.name = c.name;
                pr.type = c.type;
                pr.addr = c.addr;
                pr.alreadyAdded = existingAddrs.count(ToLowerAscii(pr.addr)) > 0;

                // Fast localhost TCP listen check (350ms timeout)
                SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                if (s != INVALID_SOCKET) {
                    u_long nb = 1;
                    ioctlsocket(s, FIONBIO, &nb);
                    sockaddr_in sa = {};
                    sa.sin_family = AF_INET;
                    sa.sin_port = htons((u_short)c.port);
                    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
                    connect(s, (sockaddr*)&sa, sizeof(sa));
                    fd_set wfds, efds;
                    FD_ZERO(&wfds); FD_ZERO(&efds);
                    FD_SET(s, &wfds); FD_SET(s, &efds);
                    timeval tv = { 0, 350000 };
                    int sel = select(0, NULL, &wfds, &efds, &tv);
                    int soErr = 1; int errLen = sizeof(soErr);
                    if (sel > 0 && !FD_ISSET(s, &efds) &&
                        getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&soErr, &errLen) == 0 && soErr == 0) {
                        pr.portOpen = true;
                    }
                    closesocket(s);
                }

                if (pr.portOpen) {
                    UpstreamNode probe;
                    probe.name = c.name;
                    probe.type = c.type;
                    probe.addr = c.addr;
                    pr.latencyMs = TestSingleUpstream(probe, checkUrl);
                    if (pr.latencyMs < 0) {
                        // Mixed ports often speak both; try alternate protocol once.
                        probe.type = (pr.type == "SOCKS5") ? "Mixed" : "SOCKS5";
                        int altLat = TestSingleUpstream(probe, checkUrl);
                        if (altLat >= 0) {
                            pr.type = probe.type;
                            pr.latencyMs = altLat;
                        }
                    }
                }
                results[i] = std::move(pr);
            });
        }
        for (auto& w : workers) w.join();

        std::sort(results.begin(), results.end(), [](const ProbeResult& a, const ProbeResult& b) {
            int rankA = (a.latencyMs >= 0) ? 0 : (a.portOpen ? 1 : 2);
            int rankB = (b.latencyMs >= 0) ? 0 : (b.portOpen ? 1 : 2);
            if (rankA != rankB) return rankA < rankB;
            if (rankA == 0 && a.latencyMs != b.latencyMs) return a.latencyMs < b.latencyMs;
            return a.addr < b.addr;
        });

        json items = json::array();
        int bestIdx = -1;
        for (size_t i = 0; i < results.size(); ++i) {
            const auto& r = results[i];
            if (!r.portOpen) continue;
            if (bestIdx < 0 && r.latencyMs >= 0) bestIdx = (int)items.size();
            items.push_back({
                {"name", r.name},
                {"type", r.type},
                {"addr", r.addr},
                {"portOpen", r.portOpen},
                {"latencyMs", r.latencyMs},
                {"alreadyAdded", r.alreadyAdded}
            });
        }
        return { {"ok", true}, {"items", items}, {"bestIndex", bestIdx} };
    }

    if (method == "dns/update") {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (params.contains("enabled")) m_dns.enabled = params.value("enabled", m_dns.enabled);
            if (params.contains("server")) m_dns.server = params.value("server", m_dns.server);
            if (params.contains("port")) m_dns.port = params.value("port", m_dns.port);
            if (params.contains("blockDoh")) m_dns.blockDoh = params.value("blockDoh", m_dns.blockDoh);
        }
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "dns/clearLogs") {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_dnsLogs.clear();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "settings/update") {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (params.contains("language")) {
                std::string lang = params.value("language", m_settings.language);
                m_settings.language = (lang == "en") ? "en" : "zh-CN";
            }
            if (params.contains("checkUrl")) m_settings.checkUrl = params.value("checkUrl", m_settings.checkUrl);
            if (params.contains("checkIntervalSec")) m_settings.checkIntervalSec = params.value("checkIntervalSec", m_settings.checkIntervalSec);
            if (params.contains("logLevel")) m_settings.logLevel = params.value("logLevel", m_settings.logLevel);
            if (params.contains("minimizeToTray")) m_settings.minimizeToTray = params.value("minimizeToTray", m_settings.minimizeToTray);
            if (params.contains("strictDns")) {
                m_settings.strictDns = params.value("strictDns", m_settings.strictDns);
                m_dns.enabled = m_settings.strictDns;
            }
            if (params.contains("onboardingDone")) {
                m_settings.onboardingDone = params.value("onboardingDone", m_settings.onboardingDone);
            }
        }
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "logs/clear") {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_logs.clear();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "config/importOfficial") {
#ifdef GHOST_ENABLE_OFFICIAL_IMPORT
        std::string customDir = params.value("dir", "");
        return ImportOfficialConfig(customDir);
#else
        return { {"ok", false}, {"error", "当前为通用版，未编译官方配置导入模块"} };
#endif
    }

    if (method == "system/getAutostart") {
        std::wstring val;
        bool enabled = QueryWindowsAutoStart(val);
        return { {"ok", true}, {"enabled", enabled} };
    }

    if (method == "system/setAutostart") {
        bool enable = params.value("enabled", false);
        std::string err;
        bool ok = SetWindowsAutoStart(enable, err);
        if (ok) {
            AppendLogLine(enable
                ? "[AutoStart] Registered Windows login autostart (--autostart --minimized)"
                : "[AutoStart] Removed Windows login autostart");
        }
        std::wstring val;
        bool cur = QueryWindowsAutoStart(val);
        return { {"ok", ok}, {"enabled", cur}, {"error", err}, {"state", BuildDashboardState()} };
    }

    if (method == "service/status") {
        ServiceStatusInfo info = QueryWatchdogServiceStatus();
        return {
            {"ok", true},
            {"service", {
                {"installed", info.installed},
                {"running", info.running},
                {"brokerConnected", info.brokerConnected}
            }}
        };
    }

    if (method == "service/install" || method == "service/uninstall") {
        bool install = (method == "service/install");
        std::string err;
        bool ok = InstallOrUninstallWatchdogService(install, err);
        if (ok) {
            AppendLogLine(install ? "[Service] Installed & started GhostProxifier broker service"
                                  : "[Service] Uninstalled GhostProxifier broker service");
        }
        return { {"ok", ok}, {"error", err}, {"state", BuildDashboardState()} };
    }

    if (method == "service/start" || method == "service/stop") {
        bool start = (method == "service/start");
        std::string err;
        bool ok = StartOrStopWatchdogService(start, err);
        return { {"ok", ok}, {"error", err}, {"state", BuildDashboardState()} };
    }

    if (method == "app/checkUpdate") {
        auto winHttpGet = [](const std::wstring& url, std::string& outBody, std::string& outErr) -> bool {
            URL_COMPONENTS uc = { sizeof(uc) };
            wchar_t host[256] = {}, path[2048] = {};
            uc.lpszHostName = host; uc.dwHostNameLength = 256;
            uc.lpszUrlPath = path; uc.dwUrlPathLength = 2048;
            if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc)) {
                outErr = "Invalid update URL";
                return false;
            }
            HINTERNET hSess = WinHttpOpen(L"GhostProxifier-Updater/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, NULL, NULL, 0);
            if (!hSess) { outErr = "WinHttpOpen failed"; return false; }
            DWORD to = 8000;
            WinHttpSetTimeouts(hSess, to, to, to, to);
            HINTERNET hConn = WinHttpConnect(hSess, host, uc.nPort, 0);
            if (!hConn) { WinHttpCloseHandle(hSess); outErr = "无法连接 GitHub API"; return false; }
            DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
            HINTERNET hReq = WinHttpOpenRequest(hConn, L"GET", path, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
            if (!hReq) { WinHttpCloseHandle(hConn); WinHttpCloseHandle(hSess); outErr = "WinHttpOpenRequest failed"; return false; }
            WinHttpAddRequestHeaders(hReq, L"Accept: application/vnd.github+json\r\n", -1L, WINHTTP_ADDREQ_FLAG_ADD);
            BOOL sent = WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, NULL, 0, 0, 0) &&
                        WinHttpReceiveResponse(hReq, NULL);
            DWORD status = 0, stSz = sizeof(status);
            if (sent) WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &status, &stSz, NULL);
            if (!sent || status < 200 || status >= 300) {
                WinHttpCloseHandle(hReq); WinHttpCloseHandle(hConn); WinHttpCloseHandle(hSess);
                outErr = (status == 404) ? "仓库暂未发布 Release" : ("GitHub API 返回状态 " + std::to_string(status));
                return false;
            }
            outBody.clear();
            DWORD avail = 0;
            while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
                std::string chunk(avail, '\0');
                DWORD read = 0;
                if (WinHttpReadData(hReq, &chunk[0], avail, &read) && read > 0) {
                    outBody.append(chunk.data(), read);
                } else break;
                if (outBody.size() > 2 * 1024 * 1024) break;
            }
            WinHttpCloseHandle(hReq); WinHttpCloseHandle(hConn); WinHttpCloseHandle(hSess);
            return true;
        };

        std::string body, err;
        std::wstring apiUrl = L"https://api.github.com/repos/" + Utf8ToWide(GHOST_UPDATE_REPO) + L"/releases/latest";
        if (!winHttpGet(apiUrl.c_str(), body, err)) {
            return { {"ok", false}, {"error", err}, {"currentVersion", GHOST_APP_VERSION} };
        }
        try {
            json rel = json::parse(body);
            std::string tag = rel.value("tag_name", "");
            std::string relName = rel.value("name", tag);
            std::string notes = rel.value("body", "");
            auto parseVer = [](const std::string& v) {
                std::vector<int> parts;
                std::string cur;
                for (char c : v) {
                    if (c >= '0' && c <= '9') cur.push_back(c);
                    else if (!cur.empty()) { parts.push_back(atoi(cur.c_str())); cur.clear(); }
                }
                if (!cur.empty()) parts.push_back(atoi(cur.c_str()));
                while (parts.size() < 3) parts.push_back(0);
                return parts;
            };
            auto curV = parseVer(GHOST_APP_VERSION);
            auto newV = parseVer(tag);
            bool hasUpdate = (newV > curV);
            std::string dlUrl, assetName;
            uint64_t assetSize = 0;
#ifdef GHOST_ENABLE_OFFICIAL_IMPORT
            const std::string wantEdition = "pro";
#else
            const std::string wantEdition = "standard";
#endif
            if (rel.contains("assets") && rel["assets"].is_array()) {
                for (const auto& a : rel["assets"]) {
                    std::string aname = a.value("name", "");
                    std::string url = a.value("browser_download_url", "");
                    std::string low = ToLowerAscii(aname);
                    if (low.size() >= 4 && low.compare(low.size() - 4, 4, ".zip") == 0) {
                        if (dlUrl.empty() || low.find(wantEdition) != std::string::npos) {
                            dlUrl = url;
                            assetName = aname;
                            assetSize = a.value("size", (uint64_t)0);
                            if (low.find(wantEdition) != std::string::npos) break;
                        }
                    }
                }
            }
            return {
                {"ok", true},
                {"currentVersion", GHOST_APP_VERSION},
                {"latestVersion", tag},
                {"releaseName", relName},
                {"notes", notes},
                {"hasUpdate", hasUpdate && !dlUrl.empty()},
                {"downloadUrl", dlUrl},
                {"assetName", assetName},
                {"assetSize", assetSize}
            };
        } catch (...) {
            return { {"ok", false}, {"error", "解析 GitHub Release 响应失败"} };
        }
    }

    if (method == "app/applyUpdate") {
        std::string dlUrl = params.value("downloadUrl", "");
        if (dlUrl.rfind("https://", 0) != 0) {
            return { {"ok", false}, {"error", "无效的更新下载地址"} };
        }
        std::wstring exeDir = GetExeDirectory();
        std::wstring updaterSrc = exeDir + L"ghost_updater.exe";
        if (GetFileAttributesW(updaterSrc.c_str()) == INVALID_FILE_ATTRIBUTES) {
            return { {"ok", false}, {"error", "未找到 ghost_updater.exe"} };
        }
        wchar_t tmpDir[MAX_PATH] = {};
        GetTempPathW(MAX_PATH, tmpDir);
        std::wstring zipPath = std::wstring(tmpDir) + L"GhostUpdate_" + std::to_wstring(GetTickCount64()) + L".zip";
        std::wstring updaterReloc = std::wstring(tmpDir) + L"ghost_updater_reloc_" + std::to_wstring(GetTickCount64()) + L".exe";

        URL_COMPONENTS uc = { sizeof(uc) };
        wchar_t host[256] = {}, path[2048] = {};
        uc.lpszHostName = host; uc.dwHostNameLength = 256;
        uc.lpszUrlPath = path; uc.dwUrlPathLength = 2048;
        std::wstring wUrl = Utf8ToWide(dlUrl);
        if (!WinHttpCrackUrl(wUrl.c_str(), 0, 0, &uc)) {
            return { {"ok", false}, {"error", "更新地址格式错误"} };
        }
        HINTERNET hSess = WinHttpOpen(L"GhostProxifier-Updater/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, NULL, NULL, 0);
        if (!hSess) return { {"ok", false}, {"error", "WinHttpOpen failed"} };
        DWORD redirPolicy = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
        WinHttpSetOption(hSess, WINHTTP_OPTION_REDIRECT_POLICY, &redirPolicy, sizeof(redirPolicy));
        HINTERNET hConn = WinHttpConnect(hSess, host, uc.nPort, 0);
        HINTERNET hReq = hConn ? WinHttpOpenRequest(hConn, L"GET", path, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE) : NULL;
        bool dlOk = false;
        if (hReq && WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, NULL, 0, 0, 0) &&
            WinHttpReceiveResponse(hReq, NULL)) {
            DWORD status = 0, stSz = sizeof(status);
            WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &status, &stSz, NULL);
            if (status >= 200 && status < 300) {
                std::ofstream out(zipPath.c_str(), std::ios::binary | std::ios::trunc);
                if (out.is_open()) {
                    DWORD avail = 0;
                    dlOk = true;
                    while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
                        std::vector<char> buf(avail);
                        DWORD read = 0;
                        if (!WinHttpReadData(hReq, buf.data(), avail, &read) || read == 0) break;
                        out.write(buf.data(), read);
                        if (out.fail()) { dlOk = false; break; }
                    }
                    out.close();
                }
            }
        }
        if (hReq) WinHttpCloseHandle(hReq);
        if (hConn) WinHttpCloseHandle(hConn);
        WinHttpCloseHandle(hSess);

        if (!dlOk) {
            DeleteFileW(zipPath.c_str());
            return { {"ok", false}, {"error", "下载更新压缩包失败"} };
        }
        if (!CopyFileW(updaterSrc.c_str(), updaterReloc.c_str(), FALSE)) {
            DeleteFileW(zipPath.c_str());
            return { {"ok", false}, {"error", "准备更新器失败"} };
        }

        wchar_t selfExe[MAX_PATH] = {};
        GetModuleFileNameW(NULL, selfExe, MAX_PATH);
        std::wstring targetDir = exeDir;
        while (!targetDir.empty() && (targetDir.back() == L'\\' || targetDir.back() == L'/')) targetDir.pop_back();
        std::wstring cmd = L"\"" + updaterReloc + L"\" --relocated --target-dir \"" + targetDir +
                           L"\" --zip \"" + zipPath + L"\" --pid " + std::to_wstring(GetCurrentProcessId()) +
                           L" --relaunch \"" + selfExe + L"\"";
        std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
        cmdBuf.push_back(L'\0');
        STARTUPINFOW si = { sizeof(si) };
        PROCESS_INFORMATION pi = {};
        if (!CreateProcessW(updaterReloc.c_str(), cmdBuf.data(), NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            DeleteFileW(updaterReloc.c_str());
            DeleteFileW(zipPath.c_str());
            return { {"ok", false}, {"error", "启动更新器失败"} };
        }
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);

        if (m_mainHwnd) {
            PostMessageW(m_mainHwnd, WM_APP_FORCE_EXIT, 0, 0);
        }
        return { {"ok", true} };
    }

    return { {"ok", false}, {"error", "Unknown RPC method: " + method} };
}

#ifdef GHOST_ENABLE_OFFICIAL_IMPORT
namespace {
bool FileExistsW(const std::wstring& path) {
    DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

bool ReadUtf8JsonFile(const std::wstring& path, json& outJson) {
    FILE* fp = nullptr;
    if (_wfopen_s(&fp, path.c_str(), L"rb") != 0 || !fp) return false;
    std::string raw;
    char buf[4096];
    while (true) {
        size_t n = fread(buf, 1, sizeof(buf), fp);
        if (n > 0) raw.append(buf, n);
        if (n < sizeof(buf)) break;
    }
    fclose(fp);
    if (raw.size() >= 3 && (unsigned char)raw[0] == 0xEF && (unsigned char)raw[1] == 0xBB && (unsigned char)raw[2] == 0xBF) {
        raw.erase(0, 3);
    }
    if (raw.empty()) return false;
    try {
        outJson = json::parse(raw);
        return true;
    } catch (...) {
        return false;
    }
}

std::string NormalizeProxyType(const std::string& raw) {
    if (_stricmp(raw.c_str(), "socks5") == 0) return "SOCKS5";
    if (_stricmp(raw.c_str(), "http") == 0) return "HTTP";
    return "Mixed";
}
} // namespace

json Backend::ImportOfficialConfig(const std::string& customDirUtf8) {
    std::vector<std::wstring> candidates;
    if (!customDirUtf8.empty()) {
        std::wstring w = Utf8ToWide(customDirUtf8);
        if (!w.empty() && w.back() != L'\\' && w.back() != L'/') w.push_back(L'\\');
        candidates.push_back(std::move(w));
    }

    wchar_t folderBuf[MAX_PATH] = {};
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, NULL, SHGFP_TYPE_CURRENT, folderBuf))) {
        std::wstring p = std::wstring(folderBuf) + L"\\GhostProxifier\\";
        candidates.push_back(std::move(p));
    }
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_APPDATA, NULL, SHGFP_TYPE_CURRENT, folderBuf))) {
        std::wstring p = std::wstring(folderBuf) + L"\\GhostProxifier\\";
        candidates.push_back(std::move(p));
    }

    std::wstring foundDir;
    bool hasCfg = false;
    bool hasTargets = false;
    for (const auto& dir : candidates) {
        bool c = FileExistsW(dir + L"config.json");
        bool t = FileExistsW(dir + L"targets.json");
        if (c || t) {
            foundDir = dir;
            hasCfg = c;
            hasTargets = t;
            break;
        }
    }

    if (foundDir.empty()) {
        return { {"ok", false}, {"error", "未在本机 %LOCALAPPDATA%\\GhostProxifier 中找到官方版 config.json 或 targets.json"} };
    }

    json offCfg = json::object();
    json offTargets = json::array();
    if (hasCfg && !ReadUtf8JsonFile(foundDir + L"config.json", offCfg)) {
        hasCfg = false;
    }
    if (hasTargets && !ReadUtf8JsonFile(foundDir + L"targets.json", offTargets)) {
        hasTargets = false;
    }
    if (!hasCfg && !hasTargets) {
        return { {"ok", false}, {"error", "找到官方版配置目录，但 config.json / targets.json 解析失败"} };
    }

    int upstreamAdded = 0;
    int upstreamUpdated = 0;
    int targetsAdded = 0;
    int targetsUpdated = 0;
    int targetsSkipped = 0;

    {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::map<std::string, std::string> officialToLocalNodeId;
        std::string officialActiveId;

        if (offCfg.contains("upstream") && offCfg["upstream"].is_array()) {
            for (const auto& u : offCfg["upstream"]) {
                if (!u.is_object()) continue;
                std::string offId = u.value("id", "");
                std::string name = u.value("name", "");
                std::string addr = u.value("addr", "");
                if (addr.empty()) continue;

                std::string normType = NormalizeProxyType(u.value("type", "Mixed"));
                std::string user = u.contains("user") ? u.value("user", "") : u.value("username", "");
                std::string pass = u.contains("pass") ? u.value("pass", "") : u.value("password", "");
                bool autoCheck = u.contains("autoProbe") ? u.value("autoProbe", false) : u.value("autoCheck", false);
                bool isActive = u.value("active", false);
                bool builtin = u.value("builtin", false);

                int matchIdx = -1;
                if (!offId.empty()) {
                    for (size_t i = 0; i < m_upstreams.size(); ++i) {
                        if (m_upstreams[i].id == offId) { matchIdx = (int)i; break; }
                    }
                }
                if (matchIdx < 0) {
                    std::string addrLow = ToLowerAscii(addr);
                    for (size_t i = 0; i < m_upstreams.size(); ++i) {
                        if (ToLowerAscii(m_upstreams[i].addr) == addrLow &&
                            _stricmp(m_upstreams[i].type.c_str(), normType.c_str()) == 0) {
                            matchIdx = (int)i;
                            break;
                        }
                    }
                }

                if (matchIdx >= 0) {
                    auto& existing = m_upstreams[matchIdx];
                    bool endpointChanged = (existing.addr != addr || existing.type != normType ||
                        existing.username != user || existing.password != pass);
                    if (!name.empty()) existing.name = name;
                    existing.type = normType;
                    existing.addr = addr;
                    existing.username = user;
                    existing.password = pass;
                    existing.autoCheck = autoCheck;
                    existing.builtin = existing.builtin || builtin;
                    if (endpointChanged) {
                        existing.latencyMs = -1;
                        existing.lastCheck.clear();
                    }
                    if (!offId.empty()) officialToLocalNodeId[offId] = existing.id;
                    if (isActive) officialActiveId = existing.id;
                    upstreamUpdated++;
                } else {
                    UpstreamNode node;
                    bool idTaken = false;
                    if (!offId.empty()) {
                        for (const auto& existing : m_upstreams) {
                            if (existing.id == offId) { idTaken = true; break; }
                        }
                    }
                    node.id = (!offId.empty() && !idTaken) ? offId : GenerateShortId("node");
                    node.name = !name.empty() ? name : node.id;
                    node.type = normType;
                    node.addr = addr;
                    node.username = user;
                    node.password = pass;
                    node.autoCheck = autoCheck;
                    node.active = false;
                    node.builtin = builtin;
                    if (!offId.empty()) officialToLocalNodeId[offId] = node.id;
                    if (isActive) officialActiveId = node.id;
                    m_upstreams.push_back(std::move(node));
                    upstreamAdded++;
                }
            }

            if (!officialActiveId.empty()) {
                for (auto& u : m_upstreams) {
                    u.active = (u.id == officialActiveId);
                }
            }
            EnsureDefaultConfig();
        }

        if (offTargets.is_array()) {
            std::set<std::string> validNodeIds;
            for (const auto& u : m_upstreams) validNodeIds.insert(u.id);

            std::set<std::string> usedTargetIds;
            std::map<std::string, size_t> existingTargetByKey;
            for (size_t i = 0; i < m_targets.size(); ++i) {
                usedTargetIds.insert(m_targets[i].id);
                existingTargetByKey[ToLowerAscii(m_targets[i].path) + "|" + ToLowerAscii(m_targets[i].args)] = i;
            }

            for (const auto& t : offTargets) {
                if (!t.is_object()) continue;
                std::string path = t.value("path", "");
                if (path.empty()) {
                    targetsSkipped++;
                    continue;
                }
                std::string args = t.value("args", "");
                std::string alias = t.value("alias", "");
                if (alias.empty()) alias = t.value("name", "");
                std::string offNodeId = t.value("nodeId", "");
                std::string mappedNodeId;
                if (!offNodeId.empty()) {
                    auto it = officialToLocalNodeId.find(offNodeId);
                    if (it != officialToLocalNodeId.end()) {
                        mappedNodeId = it->second;
                    } else if (validNodeIds.count(offNodeId)) {
                        mappedNodeId = offNodeId;
                    }
                }
                std::string dnsMode = t.value("dnsMode", "dot");
                if (dnsMode != "system") dnsMode = "dot";
                bool syncHandshake = t.contains("sync") ? t.value("sync", false) : t.value("syncHandshake", false);
                bool autoTree = t.contains("smart") ? t.value("smart", true) : t.value("autoTree", true);
                bool autoLaunch = t.value("autoLaunch", false);

                std::string derivedName = alias;
                if (derivedName.empty()) {
                    derivedName = WideToUtf8(GetFileNameFromPath(Utf8ToWide(path)));
                }

                std::string key = ToLowerAscii(path) + "|" + ToLowerAscii(args);
                auto kit = existingTargetByKey.find(key);
                if (kit != existingTargetByKey.end()) {
                    auto& existing = m_targets[kit->second];
                    if (!alias.empty()) existing.name = alias;
                    existing.nodeId = mappedNodeId;
                    existing.dnsMode = dnsMode;
                    existing.syncHandshake = syncHandshake;
                    existing.autoTree = autoTree;
                    existing.autoLaunch = autoLaunch;
                    targetsUpdated++;
                } else {
                    TargetApp app;
                    std::string guid = t.value("guid", "");
                    if (!guid.empty() && usedTargetIds.find(guid) == usedTargetIds.end()) {
                        app.id = guid;
                    } else {
                        app.id = GenerateShortId("app");
                    }
                    usedTargetIds.insert(app.id);
                    app.name = derivedName;
                    app.path = path;
                    app.args = args;
                    app.nodeId = mappedNodeId;
                    app.dnsMode = dnsMode;
                    app.syncHandshake = syncHandshake;
                    app.autoTree = autoTree;
                    app.autoLaunch = autoLaunch;
                    existingTargetByKey[key] = m_targets.size();
                    m_targets.push_back(std::move(app));
                    targetsAdded++;
                }
            }
        }
    }

    SaveConfig();
    AppendLogLine("[Import] Imported official config from " + WideToUtf8(foundDir) +
        " (nodes +" + std::to_string(upstreamAdded) + "/~" + std::to_string(upstreamUpdated) +
        ", targets +" + std::to_string(targetsAdded) + "/~" + std::to_string(targetsUpdated) + ")");

    return {
        {"ok", true},
        {"sourceDir", WideToUtf8(foundDir)},
        {"upstreamAdded", upstreamAdded},
        {"upstreamUpdated", upstreamUpdated},
        {"targetsAdded", targetsAdded},
        {"targetsUpdated", targetsUpdated},
        {"targetsSkipped", targetsSkipped},
        {"state", BuildDashboardState()}
    };
}
#endif
