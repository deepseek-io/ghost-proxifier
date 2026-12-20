#include "globals.h"

// --- Global variable definitions (config module) ---
GlobalConfig g_Config;
std::mutex g_ConfigMutex;
char g_CurrentGuid[64] = "";
time_t g_InjectTime = 0;
std::atomic<bool> g_Initialized{ false };
std::atomic<bool> g_ProxyEngineInitialized{ false };
std::mutex g_EngineInitMutex;
std::atomic<int> g_DnsProxyPort{ 0 };

// --- PerformLazyInitializationInternal: background engine setup ---
void PerformLazyInitializationInternal() {
    // DNS proxy thread is already started in SetupThreadInternal.
    // This function exists as a gate target — no additional init needed.
}

// --- PerformLazyInitialization: thread-safe lazy init gate ---
void PerformLazyInitialization() {
    if (g_ProxyEngineInitialized) return;

    // Separate scope for lock_guard to avoid C2712
    {
        std::lock_guard<std::mutex> lock(g_EngineInitMutex);
        if (g_ProxyEngineInitialized) return;
        g_ProxyEngineInitialized = true;
    }

    PerformLazyInitializationInternal();
}

// --- DelayedInitThread: 2-second delayed background init ---
DWORD WINAPI DelayedInitThread(LPVOID) {
    Sleep(2000);
    PerformLazyInitialization();
    return 0;
}

// --- LoadConfigFromEnv: reads GHOST_* environment variables ---
// Falls back to ghost_config.ini in DLL directory if env vars not set.
void LoadConfigFromEnv() {
    char buf[256];
    bool gotEnv = false;
    {
        std::lock_guard<std::mutex> lock(g_ConfigMutex);
        if (GetEnvironmentVariableA("GHOST_PROXY", buf, sizeof(buf))) {
            g_Config.ProxyIP = buf; gotEnv = true;
        }
        if (GetEnvironmentVariableA("GHOST_PROXY_TYPE", buf, sizeof(buf))) {
            g_Config.ProxyType = buf;
        }
        if (GetEnvironmentVariableA("GHOST_PROXY_PORT", buf, sizeof(buf))) {
            g_Config.ProxyPort = atoi(buf);
        }
        if (GetEnvironmentVariableA("GHOST_PROXY_USER", buf, sizeof(buf))) {
            g_Config.ProxyUser = buf;
        }
        if (GetEnvironmentVariableA("GHOST_PROXY_PASS", buf, sizeof(buf))) {
            g_Config.ProxyPass = buf;
        }
        if (GetEnvironmentVariableA("GHOST_DNS", buf, sizeof(buf))) {
            g_Config.DnsIP = buf;
        }
        // C-10: GHOST_DNS_PORT is the *upstream* DNS port (CLI/GUI semantics).
        // The local gateway port (DnsProxyPort) is bound at runtime by
        // DnsProxyThread and must never come from the environment.
        if (GetEnvironmentVariableA("GHOST_DNS_PORT", buf, sizeof(buf))) {
            int p = atoi(buf);
            if (p > 0 && p <= 65535) g_Config.DnsPort = p;
        }
        if (GetEnvironmentVariableA("GHOST_DNS_MODE", buf, sizeof(buf))) {
            g_Config.DnsMode = buf;
        }
        if (GetEnvironmentVariableA("GHOST_NODE", buf, sizeof(buf))) {
            g_Config.NodeName = buf;
        }
        if (GetEnvironmentVariableA("GHOST_SYNC", buf, sizeof(buf))) {
            g_Config.SyncHandshake = (atoi(buf) != 0);
        }
        if (GetEnvironmentVariableA("GHOST_AUTO_TREE", buf, sizeof(buf))) {
            g_Config.AutoTree = (atoi(buf) != 0);
        }
        if (GetEnvironmentVariableA("GHOST_LOG_PORT", buf, sizeof(buf))) {
            g_LogPort = atoi(buf);
        }
    }

    // Fallback: read ghost_config.ini from DLL directory (matches original ghost.conf)
    if (!gotEnv) {
        char dllPath[MAX_PATH] = "";
        if (g_hDllModule) GetModuleFileNameA(g_hDllModule, dllPath, MAX_PATH);
        char* lastSlash = strrchr(dllPath, '\\');
        if (lastSlash) {
            strcpy_s(lastSlash + 1, MAX_PATH - (lastSlash + 1 - dllPath), "ghost_config.ini");
        }
        std::ifstream file(dllPath);
        if (file.is_open()) {
            std::lock_guard<std::mutex> lock(g_ConfigMutex);
            std::string line;
            while (std::getline(file, line)) {
                if (line.empty() || line[0] == '#') continue;
                size_t eq = line.find('=');
                if (eq == std::string::npos) continue;
                std::string key = line.substr(0, eq);
                std::string val = line.substr(eq + 1);
                if (key == "proxy")      g_Config.ProxyIP = val;
                else if (key == "proxy_type") g_Config.ProxyType = val;
                else if (key == "port")  g_Config.ProxyPort = atoi(val.c_str());
                else if (key == "proxy_user") g_Config.ProxyUser = val;
                else if (key == "proxy_pass") g_Config.ProxyPass = val;
                else if (key == "dns")   g_Config.DnsIP = val;
                else if (key == "dns_port") {
                    int p = atoi(val.c_str());
                    if (p > 0 && p <= 65535) g_Config.DnsPort = p;
                }
                else if (key == "dns_mode") g_Config.DnsMode = val;
                else if (key == "node")  g_Config.NodeName = val;
                else if (key == "sync")  g_Config.SyncHandshake = (val == "1");
                else if (key == "auto_tree") g_Config.AutoTree = (val == "1");
                else if (key == "log_port") g_LogPort = atoi(val.c_str());
            }
        }
    }
}

// C-20: config variables handed to (and read from) the environment.
static const char* const kGhostConfigEnvNames[] = {
    "GHOST_PROXY", "GHOST_PROXY_TYPE", "GHOST_PROXY_PORT", "GHOST_PROXY_USER",
    "GHOST_PROXY_PASS", "GHOST_DNS", "GHOST_DNS_PORT", "GHOST_DNS_MODE",
    "GHOST_NODE", "GHOST_SYNC", "GHOST_AUTO_TREE", "GHOST_LOG_PORT", "GHOST_GUID",
};

// --- ScrubGhostEnvFromSelf (C-20) ---
// The config (including the proxy password) used to be re-exported into this
// process's environment, so EVERY child inherited it, injected or not. It is
// now removed after LoadConfigFromEnv/GhostInit have read it; children that
// are auto-injected get it explicitly via BuildChildEnvironmentBlock instead.
void ScrubGhostEnvFromSelf() {
    for (const char* name : kGhostConfigEnvNames)
        SetEnvironmentVariableA(name, NULL);
    // Still read at runtime by StatsThread.
    SetEnvironmentVariableA("GHOST_STATS_PORT", "45002");
}

static std::wstring AnsiToWide(const std::string& s) {
    if (s.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_ACP, 0, s.c_str(), (int)s.size(), NULL, 0);
    if (n <= 0) return std::wstring();
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_ACP, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

static bool IsGhostEnvEntry(const std::wstring& entry) {
    return entry.size() >= 6 && _wcsnicmp(entry.c_str(), L"GHOST_", 6) == 0;
}

// Name part used for sorting ("=C:" style entries keep their leading '=').
static std::wstring EnvEntryName(const std::wstring& entry) {
    size_t eq = entry.find(L'=', 1);
    return eq == std::wstring::npos ? entry : entry.substr(0, eq);
}

// --- BuildChildEnvironmentBlock (C-20) ---
// Returns a Unicode environment block (use with CREATE_UNICODE_ENVIRONMENT)
// made of the caller-supplied block (or this process's environment when
// callerEnv is NULL) minus any GHOST_* entries, plus the current config.
// Values go through CP_ACP because the child reads them with
// GetEnvironmentVariableA, exactly like the values this DLL received.
std::vector<wchar_t> BuildChildEnvironmentBlock(const void* callerEnv, bool callerEnvIsUnicode) {
    std::vector<std::wstring> entries;
    if (callerEnv) {
        if (callerEnvIsUnicode) {
            for (const wchar_t* p = (const wchar_t*)callerEnv; *p; p += wcslen(p) + 1)
                entries.emplace_back(p);
        } else {
            for (const char* p = (const char*)callerEnv; *p; p += strlen(p) + 1)
                entries.push_back(AnsiToWide(p));
        }
    } else {
        LPWCH env = GetEnvironmentStringsW();
        if (env) {
            for (const wchar_t* p = env; *p; p += wcslen(p) + 1)
                entries.emplace_back(p);
            FreeEnvironmentStringsW(env);
        }
    }
    entries.erase(std::remove_if(entries.begin(), entries.end(),
        [](const std::wstring& e) { return e.empty() || IsGhostEnvEntry(e); }), entries.end());

    {
        std::lock_guard<std::mutex> lock(g_ConfigMutex);
        auto add = [&](const wchar_t* name, const std::string& val) {
            entries.push_back(std::wstring(name) + L"=" + AnsiToWide(val));
        };
        add(L"GHOST_PROXY", g_Config.ProxyIP);
        add(L"GHOST_PROXY_TYPE", g_Config.ProxyType);
        add(L"GHOST_PROXY_PORT", std::to_string(g_Config.ProxyPort));
        if (!g_Config.ProxyUser.empty()) add(L"GHOST_PROXY_USER", g_Config.ProxyUser);
        if (!g_Config.ProxyPass.empty()) add(L"GHOST_PROXY_PASS", g_Config.ProxyPass);
        add(L"GHOST_DNS", g_Config.DnsIP);
        add(L"GHOST_DNS_PORT", std::to_string(g_Config.DnsPort));
        add(L"GHOST_DNS_MODE", g_Config.DnsMode);
        add(L"GHOST_NODE", g_Config.NodeName);
        add(L"GHOST_SYNC", g_Config.SyncHandshake ? "1" : "0");
        add(L"GHOST_AUTO_TREE", g_Config.AutoTree ? "1" : "0");
        add(L"GHOST_LOG_PORT", std::to_string(g_LogPort));
        add(L"GHOST_STATS_PORT", "45002");
        if (g_CurrentGuid[0]) add(L"GHOST_GUID", g_CurrentGuid);
    }

    // Windows expects the block sorted case-insensitively by name.
    std::stable_sort(entries.begin(), entries.end(),
        [](const std::wstring& a, const std::wstring& b) {
            return _wcsicmp(EnvEntryName(a).c_str(), EnvEntryName(b).c_str()) < 0;
        });

    std::vector<wchar_t> block;
    for (const std::wstring& e : entries) {
        block.insert(block.end(), e.begin(), e.end());
        block.push_back(L'\0');
    }
    if (block.empty()) block.push_back(L'\0');
    block.push_back(L'\0');
    return block;
}
