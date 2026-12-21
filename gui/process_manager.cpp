#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include <commdlg.h>
#include <objidl.h>
#include <gdiplus.h>
#include <aclapi.h>

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <vector>

#include "process_manager.h"
#include "ghost_injector.h"
#include "ghost_control.h"
#include <nlohmann/json.hpp>

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "advapi32.lib")

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return L"";
    int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), NULL, 0);
    if (len <= 0) return L"";
    std::wstring w(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], len);
    return w;
}

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return "";
    int len = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), NULL, 0, NULL, NULL);
    if (len <= 0) return "";
    std::string s(len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], len, NULL, NULL);
    return s;
}

std::wstring GetExeDirectory() {
    wchar_t buf[MAX_PATH] = {};
    GetModuleFileNameW(NULL, buf, MAX_PATH);
    std::wstring dir(buf);
    size_t pos = dir.find_last_of(L"\\/");
    return (pos != std::wstring::npos) ? dir.substr(0, pos + 1) : L".\\";
}

std::wstring GetFileNameFromPath(const std::wstring& path) {
    size_t pos = path.find_last_of(L"\\/");
    return (pos != std::wstring::npos) ? path.substr(pos + 1) : path;
}

static std::wstring ToLowerWide(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), ::towlower);
    return s;
}

bool IsPid64Bit(DWORD pid) {
#ifdef _WIN64
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return true;
    BOOL isWow64 = FALSE;
    BOOL ok = IsWow64Process(h, &isWow64);
    CloseHandle(h);
    return ok ? !isWow64 : true;
#else
    (void)pid;
    return false;
#endif
}

bool IsPidInjected(DWORD pid) {
    // C-06: an ejected Ghost stays resident but deactivated -> not "injected".
    return IsDllLoadedW(pid, L"ghost_core") && !ghostctl::IsDeactivated(pid);
}

std::wstring GetProcessImageName(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return L"";
    wchar_t path[MAX_PATH] = {};
    DWORD sz = MAX_PATH;
    bool ok = QueryFullProcessImageNameW(h, 0, path, &sz) != FALSE;
    CloseHandle(h);
    if (!ok || sz == 0) return L"";
    return GetFileNameFromPath(std::wstring(path, sz));
}

bool GetProcessCreationTimeTicks(DWORD pid, ULONGLONG& outCreationTick) {
    outCreationTick = 0;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return false;
    FILETIME created = {}, exited = {}, kernel = {}, user = {};
    bool ok = GetProcessTimes(h, &created, &exited, &kernel, &user) != FALSE;
    CloseHandle(h);
    if (!ok) return false;
    ULARGE_INTEGER u;
    u.LowPart = created.dwLowDateTime;
    u.HighPart = created.dwHighDateTime;
    outCreationTick = u.QuadPart;
    return true;
}

static std::vector<RunningProcessItem> ReadProcesses(
    const DashboardInterest* interest, DashboardCache* cache) {
    std::vector<RunningProcessItem> result;
    const auto now = GetTickCount64();

    struct WinTitleMapCtx {
        std::map<DWORD, std::wstring> titles;
    } winCtx;
    // Window captions are used only by the on-demand process picker.
    if (!interest) EnumWindows([](HWND hwnd, LPARAM lp) -> BOOL {
        if (!IsWindowVisible(hwnd)) return TRUE;
        if (GetWindow(hwnd, GW_OWNER) != NULL) return TRUE;
        int len = GetWindowTextLengthW(hwnd);
        if (len <= 0) return TRUE;
        DWORD pid = 0;
        GetWindowThreadProcessId(hwnd, &pid);
        if (pid == 0) return TRUE;
        auto* ctx = reinterpret_cast<WinTitleMapCtx*>(lp);
        if (ctx->titles.find(pid) == ctx->titles.end()) {
            std::wstring buf(len + 1, L'\0');
            int got = GetWindowTextW(hwnd, &buf[0], len + 1);
            if (got > 0) {
                buf.resize(got);
                ctx->titles[pid] = std::move(buf);
            }
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&winCtx));

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return result;

    DWORD selfPid = GetCurrentProcessId();
    PROCESSENTRY32W pe = { sizeof(pe) };
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == 0 || pe.th32ProcessID == 4 || pe.th32ProcessID == selfPid) {
                continue;
            }
            const DWORD pid = pe.th32ProcessID;
            const bool heartbeat = interest && interest->heartbeats.count(pid);
            const bool changed = interest && interest->changed.count(pid);
            if (interest) {
                const bool managed = interest->terminals.count(pid) ||
                    interest->names.count(ToLowerWide(pe.szExeFile));
                if (!cache->interested(pid, managed, heartbeat, changed)) continue;
            }
            RunningProcessItem item;
            item.pid = pe.th32ProcessID;
            item.parentPid = pe.th32ParentProcessID;
            item.name = pe.szExeFile;
            auto wtit = winCtx.titles.find(item.pid);
            if (wtit != winCtx.titles.end()) {
                item.windowTitle = wtit->second;
            }

            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            if (h) {
                FILETIME created{}, exited{}, kernel{}, user{};
                if (interest && GetProcessTimes(h, &created, &exited, &kernel, &user)) {
                    item.creationTicks = (static_cast<ULONGLONG>(created.dwHighDateTime) << 32)
                        | created.dwLowDateTime;
                }
                wchar_t path[MAX_PATH] = {};
                DWORD sz = MAX_PATH;
                if (QueryFullProcessImageNameW(h, 0, path, &sz)) {
                    item.fullPath = path;
                }
                BOOL isWow64 = FALSE;
                if (IsWow64Process(h, &isWow64)) {
                    item.is64Bit = !isWow64;
                }
                CloseHandle(h);
            }
            const auto probe = [pid] { return IsPidInjected(pid); };
            item.injected = cache ? cache->check(pid, item.creationTicks, now, heartbeat, changed, probe)
                                  : probe();
            result.push_back(std::move(item));
        } while (Process32NextW(snap, &pe));
        if (cache && GetLastError() == ERROR_NO_MORE_FILES) cache->finish();
    }

    CloseHandle(snap);
    return result;
}

std::vector<RunningProcessItem> EnumerateProcessesDetailed() {
    return ReadProcesses(nullptr, nullptr);
}

std::vector<RunningProcessItem> EnumerateDashboardProcesses(
    const DashboardInterest& interest, DashboardCache& cache) {
    return ReadProcesses(&interest, &cache);
}

std::vector<DWORD> CollectProcessTree(DWORD rootPid) {
    std::vector<DWORD> all;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return all;

    std::vector<std::pair<DWORD, DWORD>> pairs; // (pid, ppid)
    PROCESSENTRY32W pe = { sizeof(pe) };
    if (Process32FirstW(snap, &pe)) {
        do {
            pairs.emplace_back(pe.th32ProcessID, pe.th32ParentProcessID);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);

    // G-07: th32ParentProcessID is never updated when the parent exits, so a
    // recycled parent PID would "adopt" unrelated orphans. A real child is
    // always created after its parent; reject candidates created earlier.
    std::map<DWORD, ULONGLONG> ctCache;
    auto creationOf = [&ctCache](DWORD pid) -> ULONGLONG {
        auto it = ctCache.find(pid);
        if (it != ctCache.end()) return it->second;
        ULONGLONG ct = 0;
        if (!GetProcessCreationTimeTicks(pid, ct)) ct = 0;
        ctCache[pid] = ct;
        return ct;
    };

    std::vector<DWORD> queue = { rootPid };
    for (size_t i = 0; i < queue.size(); ++i) {
        DWORD parent = queue[i];
        for (const auto& p : pairs) {
            if (p.second == parent && p.first != rootPid && p.first != parent &&
                std::find(all.begin(), all.end(), p.first) == all.end()) {
                ULONGLONG parentCt = creationOf(parent);
                ULONGLONG childCt = creationOf(p.first);
                if (parentCt != 0 && childCt != 0 && childCt < parentCt) {
                    continue;  // parent PID was reused; not our descendant
                }
                all.push_back(p.first);
                queue.push_back(p.first);
            }
        }
    }
    return all;
}

// G-03: serializes "write ghost_config.ini / set GHOST_* / inject" so that two
// concurrent injections cannot overwrite each other's config before the DLL
// (which reads it synchronously in DllMain) has consumed it.
static std::mutex g_injectMutex;

static void EnsureIniAppContainerReadAcl(const std::wstring& iniPath) {
    static std::mutex s_aclMutex;
    static std::set<std::wstring> s_granted;

    std::wstring key = ToLowerWide(iniPath);
    {
        std::lock_guard<std::mutex> lock(s_aclMutex);
        if (s_granted.count(key)) return;
        s_granted.insert(key);
    }

    BYTE sidBuf[SECURITY_MAX_SID_SIZE] = {};
    DWORD sidSize = sizeof(sidBuf);
    if (!CreateWellKnownSid(WinBuiltinAnyPackageSid, NULL, sidBuf, &sidSize)) {
        return;
    }

    PACL pOldDacl = NULL;
    PSECURITY_DESCRIPTOR pSd = NULL;
    if (GetNamedSecurityInfoW(iniPath.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
            NULL, NULL, &pOldDacl, NULL, &pSd) != ERROR_SUCCESS) {
        return;
    }

    EXPLICIT_ACCESSW ea = {};
    ea.grfAccessPermissions = FILE_GENERIC_READ;
    ea.grfAccessMode = GRANT_ACCESS;
    ea.grfInheritance = NO_INHERITANCE;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    ea.Trustee.ptstrName = (LPWSTR)sidBuf;

    PACL pNewDacl = NULL;
    if (SetEntriesInAclW(1, &ea, pOldDacl, &pNewDacl) == ERROR_SUCCESS && pNewDacl) {
        SetNamedSecurityInfoW((LPWSTR)iniPath.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
            NULL, NULL, pNewDacl, NULL);
        LocalFree(pNewDacl);
    }
    if (pSd) LocalFree(pSd);
}

bool WriteDllConfigFile(const std::wstring& dllDir, const ProxyLaunchConfig& cfg) {
    std::wstring iniPath = dllDir + L"ghost_config.ini";
    std::ofstream f(iniPath.c_str(), std::ios::out | std::ios::trunc);
    if (!f.is_open()) return false;
    f << "proxy=" << cfg.proxyIp << "\n";
    f << "proxy_type=" << cfg.proxyType << "\n";
    f << "port=" << cfg.proxyPort << "\n";
    f << "proxy_user=" << cfg.proxyUser << "\n";
    f << "proxy_pass=" << cfg.proxyPass << "\n";
    f << "dns=" << cfg.dnsIp << "\n";
    f << "dns_port=" << cfg.dnsPort << "\n";
    f << "dns_mode=" << cfg.dnsMode << "\n";
    f << "node=" << cfg.nodeName << "\n";
    f << "sync=" << (cfg.syncHandshake ? "1" : "0") << "\n";
    f << "auto_tree=" << (cfg.autoTree ? "1" : "0") << "\n";
    f << "log_port=" << cfg.logPort << "\n";
    f << "stats_port=" << cfg.statsPort << "\n";
    f << "udp_mode=" << (cfg.udpMode.empty() ? "block_quic" : cfg.udpMode) << "\n";
    f << "route_processes=" << cfg.routeProcesses << "\n";
    f << "direct_processes=" << cfg.directProcesses << "\n";
    f << "route_domains=" << cfg.routeDomains << "\n";
    f << "direct_domains=" << cfg.directDomains << "\n";
    f.flush();
    bool ok = !f.fail();
    f.close();
    if (ok) {
        EnsureIniAppContainerReadAcl(iniPath);
    }
    return ok && !f.fail();
}

static void ApplyGhostEnvToSelf(const ProxyLaunchConfig& cfg) {
    SetEnvironmentVariableA("GHOST_PROXY", cfg.proxyIp.c_str());
    SetEnvironmentVariableA("GHOST_PROXY_TYPE", cfg.proxyType.c_str());
    SetEnvironmentVariableA("GHOST_PROXY_PORT", std::to_string(cfg.proxyPort).c_str());
    SetEnvironmentVariableA("GHOST_PROXY_USER", cfg.proxyUser.c_str());
    SetEnvironmentVariableA("GHOST_PROXY_PASS", cfg.proxyPass.c_str());
    SetEnvironmentVariableA("GHOST_DNS", cfg.dnsIp.c_str());
    SetEnvironmentVariableA("GHOST_DNS_PORT", std::to_string(cfg.dnsPort).c_str());
    SetEnvironmentVariableA("GHOST_DNS_MODE", cfg.dnsMode.c_str());
    SetEnvironmentVariableA("GHOST_NODE", cfg.nodeName.c_str());
    SetEnvironmentVariableA("GHOST_SYNC", cfg.syncHandshake ? "1" : "0");
    SetEnvironmentVariableA("GHOST_AUTO_TREE", cfg.autoTree ? "1" : "0");
    SetEnvironmentVariableA("GHOST_LOG_PORT", std::to_string(cfg.logPort).c_str());
    SetEnvironmentVariableA("GHOST_STATS_PORT", std::to_string(cfg.statsPort).c_str());
    // Always set or clear, so a GUID from a previous injection never leaks into this one.
    SetEnvironmentVariableA("GHOST_GUID", cfg.guid.empty() ? NULL : cfg.guid.c_str());
    SetEnvironmentVariableA("GHOST_UDP_MODE", cfg.udpMode.empty() ? "block_quic" : cfg.udpMode.c_str());
    SetEnvironmentVariableA("GHOST_ROUTE_PROCESSES", cfg.routeProcesses.empty() ? NULL : cfg.routeProcesses.c_str());
    SetEnvironmentVariableA("GHOST_DIRECT_PROCESSES", cfg.directProcesses.empty() ? NULL : cfg.directProcesses.c_str());
    SetEnvironmentVariableA("GHOST_ROUTE_DOMAINS", cfg.routeDomains.empty() ? NULL : cfg.routeDomains.c_str());
    SetEnvironmentVariableA("GHOST_DIRECT_DOMAINS", cfg.directDomains.empty() ? NULL : cfg.directDomains.c_str());
}

bool InjectProcessByPid(DWORD pid, const ProxyLaunchConfig& cfg, std::string& outError, bool allowElevation) {
    std::wstring exeDir = GetExeDirectory();
    bool target64 = IsPid64Bit(pid);
    std::wstring dllPath = exeDir + (target64 ? L"ghost_core_x64.dll" : L"ghost_core_x86.dll");

    if (GetFileAttributesW(dllPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        outError = "Core DLL not found: " + WideToUtf8(dllPath);
        return false;
    }

    std::lock_guard<std::mutex> injectLock(g_injectMutex);
    ApplyGhostEnvToSelf(cfg);
    // An already-running target does not inherit our environment, so the DLL
    // falls back to ghost_config.ini. If that cannot be written the target would
    // pick up stale settings — treat it as a hard error.
    if (!WriteDllConfigFile(exeDir, cfg)) {
        outError = "Failed to write ghost_config.ini in " + WideToUtf8(exeDir) +
                   " (check folder permissions)";
        return false;
    }

    if (!InjectDllExW(pid, dllPath.c_str(), allowElevation)) {
        outError = "Failed to inject PID " + std::to_string(pid) + " (try running as Administrator for elevated targets)";
        return false;
    }
    return true;
}

struct CaseInsensitiveLess {
    bool operator()(const std::wstring& a, const std::wstring& b) const {
        return _wcsicmp(a.c_str(), b.c_str()) < 0;
    }
};

static std::vector<wchar_t> BuildChildEnvironmentBlock(const ProxyLaunchConfig& cfg) {
    std::map<std::wstring, std::wstring, CaseInsensitiveLess> envMap;

    LPWCH rawEnv = GetEnvironmentStringsW();
    if (rawEnv) {
        for (LPWCH p = rawEnv; *p; p += wcslen(p) + 1) {
            std::wstring entry(p);
            size_t eq = entry.find(L'=');
            if (eq != std::wstring::npos && eq > 0) {
                envMap[entry.substr(0, eq)] = entry.substr(eq + 1);
            }
        }
        FreeEnvironmentStringsW(rawEnv);
    }

    envMap[L"GHOST_PROXY"] = Utf8ToWide(cfg.proxyIp);
    envMap[L"GHOST_PROXY_TYPE"] = Utf8ToWide(cfg.proxyType);
    envMap[L"GHOST_PROXY_PORT"] = std::to_wstring(cfg.proxyPort);
    envMap[L"GHOST_PROXY_USER"] = Utf8ToWide(cfg.proxyUser);
    envMap[L"GHOST_PROXY_PASS"] = Utf8ToWide(cfg.proxyPass);
    envMap[L"GHOST_DNS"] = Utf8ToWide(cfg.dnsIp);
    envMap[L"GHOST_DNS_PORT"] = std::to_wstring(cfg.dnsPort);
    envMap[L"GHOST_DNS_MODE"] = Utf8ToWide(cfg.dnsMode);
    envMap[L"GHOST_NODE"] = Utf8ToWide(cfg.nodeName);
    envMap[L"GHOST_SYNC"] = cfg.syncHandshake ? L"1" : L"0";
    envMap[L"GHOST_AUTO_TREE"] = cfg.autoTree ? L"1" : L"0";
    envMap[L"GHOST_LOG_PORT"] = std::to_wstring(cfg.logPort);
    envMap[L"GHOST_STATS_PORT"] = std::to_wstring(cfg.statsPort);
    if (!cfg.guid.empty()) {
        envMap[L"GHOST_GUID"] = Utf8ToWide(cfg.guid);
    } else {
        envMap.erase(L"GHOST_GUID");  // don't inherit a stale GUID from our own env
    }
    envMap[L"GHOST_UDP_MODE"] = Utf8ToWide(cfg.udpMode.empty() ? "block_quic" : cfg.udpMode);
    auto setOrErase = [&](const wchar_t* key, const std::string& val) {
        if (!val.empty()) envMap[key] = Utf8ToWide(val);
        else envMap.erase(key);
    };
    setOrErase(L"GHOST_ROUTE_PROCESSES", cfg.routeProcesses);
    setOrErase(L"GHOST_DIRECT_PROCESSES", cfg.directProcesses);
    setOrErase(L"GHOST_ROUTE_DOMAINS", cfg.routeDomains);
    setOrErase(L"GHOST_DIRECT_DOMAINS", cfg.directDomains);

    std::vector<wchar_t> block;
    for (const auto& kv : envMap) {
        std::wstring line = kv.first + L"=" + kv.second;
        block.insert(block.end(), line.begin(), line.end());
        block.push_back(L'\0');
    }
    block.push_back(L'\0');
    return block;
}

bool IsUwpTargetPath(const std::string& path) {
    return path.rfind("uwp:", 0) == 0 || path.rfind("UWP:", 0) == 0 ||
           path.rfind("shell:AppsFolder\\", 0) == 0;
}

bool IsUwpTargetPathW(const std::wstring& path) {
    return _wcsnicmp(path.c_str(), L"uwp:", 4) == 0 ||
           _wcsnicmp(path.c_str(), L"shell:AppsFolder\\", 17) == 0;
}

static std::wstring ExtractUwpAumidW(const std::wstring& path) {
    if (_wcsnicmp(path.c_str(), L"uwp:", 4) == 0) return path.substr(4);
    if (_wcsnicmp(path.c_str(), L"shell:AppsFolder\\", 17) == 0) return path.substr(17);
    return path;
}

ResolvedShortcut ResolveWindowsShortcut(const std::wstring& lnkPath);

bool LaunchProcessSuspendedAndInject(
    const std::wstring& exePath,
    const std::wstring& args,
    const ProxyLaunchConfig& cfg,
    DWORD& outPid,
    std::string& outError) {
    outPid = 0;

    if (IsUwpTargetPathW(exePath)) {
        std::wstring aumid = ExtractUwpAumidW(exePath);
        std::wstring exeDir = GetExeDirectory();
        std::wstring helper = exeDir + L"ghost_launcher_uwp.exe";
        if (GetFileAttributesW(helper.c_str()) == INVALID_FILE_ATTRIBUTES) {
            outError = "UWP launcher not found: " + WideToUtf8(helper);
            return false;
        }
        wchar_t tmpDir[MAX_PATH] = {};
        GetTempPathW(MAX_PATH, tmpDir);
        std::wstring pidFile = std::wstring(tmpDir) + L"ghost_uwp_pid_" + std::to_wstring(GetTickCount64()) + L".txt";

        std::lock_guard<std::mutex> injectLock(g_injectMutex);
        if (!WriteDllConfigFile(exeDir, cfg)) {
            outError = "Failed to write ghost_config.ini for UWP launch";
            return false;
        }

        std::wstring cmd = L"\"" + helper + L"\" --launch \"" + aumid + L"\"";
        if (!args.empty()) cmd += L" --args \"" + args + L"\"";
        cmd += L" --pid-out \"" + pidFile + L"\"";
        std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
        cmdBuf.push_back(L'\0');

        STARTUPINFOW si = { sizeof(si) };
        PROCESS_INFORMATION pi = {};
        if (!CreateProcessW(helper.c_str(), cmdBuf.data(), NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, exeDir.c_str(), &si, &pi)) {
            DeleteFileW(pidFile.c_str());
            outError = "Failed to start ghost_launcher_uwp.exe";
            return false;
        }
        DWORD w = WaitForSingleObject(pi.hProcess, 15000);
        DWORD exitCode = 1;
        GetExitCodeProcess(pi.hProcess, &exitCode);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);

        std::ifstream pf(pidFile.c_str());
        if (pf.is_open()) {
            unsigned long parsed = 0;
            if (pf >> parsed) outPid = (DWORD)parsed;
            pf.close();
        }
        DeleteFileW(pidFile.c_str());

        if (w != WAIT_OBJECT_0 || exitCode != 0 || outPid == 0) {
            outError = "UWP launch/injection failed (code " + std::to_string(exitCode) + ")";
            return false;
        }
        return true;
    }

    std::wstring effectivePath = exePath;
    std::wstring effectiveArgs = args;
    std::wstring workDir;

    if (effectivePath.size() >= 4 && _wcsicmp(effectivePath.c_str() + effectivePath.size() - 4, L".lnk") == 0) {
        ResolvedShortcut rs = ResolveWindowsShortcut(effectivePath);
        if (!rs.ok || rs.targetPath.empty()) {
            outError = "Failed to resolve shortcut: " + WideToUtf8(exePath);
            return false;
        }
        effectivePath = rs.targetPath;
        if (!rs.args.empty()) {
            effectiveArgs = effectiveArgs.empty() ? rs.args : (rs.args + L" " + effectiveArgs);
        }
        workDir = rs.workDir;
    }

    if (GetFileAttributesW(effectivePath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        outError = "Target executable does not exist: " + WideToUtf8(effectivePath);
        return false;
    }

    std::wstring launchApp = effectivePath;
    std::wstring cmdLine;
    bool isBatch =
        (effectivePath.size() >= 4 && _wcsicmp(effectivePath.c_str() + effectivePath.size() - 4, L".bat") == 0) ||
        (effectivePath.size() >= 4 && _wcsicmp(effectivePath.c_str() + effectivePath.size() - 4, L".cmd") == 0);
    if (isBatch) {
        wchar_t sysDir[MAX_PATH] = {};
        GetSystemDirectoryW(sysDir, MAX_PATH);
        launchApp = std::wstring(sysDir) + L"\\cmd.exe";
        cmdLine = L"\"" + launchApp + L"\" /c \"\"" + effectivePath + L"\"";
        if (!effectiveArgs.empty()) cmdLine += L" " + effectiveArgs;
        cmdLine += L"\"";
    } else {
        cmdLine = L"\"" + launchApp + L"\"";
        if (!effectiveArgs.empty()) {
            cmdLine += L" " + effectiveArgs;
        }
    }
    std::vector<wchar_t> cmdBuf(cmdLine.begin(), cmdLine.end());
    cmdBuf.push_back(L'\0');

    if (workDir.empty()) {
        size_t slash = effectivePath.find_last_of(L"\\/");
        if (slash != std::wstring::npos) {
            workDir = effectivePath.substr(0, slash);
        }
    }

    std::wstring exeDir = GetExeDirectory();
    std::lock_guard<std::mutex> injectLock(g_injectMutex);
    // The child gets GHOST_* via its explicit environment block, which the DLL
    // prefers over the ini, so an ini write failure here is non-fatal.
    WriteDllConfigFile(exeDir, cfg);
    std::vector<wchar_t> envBlock = BuildChildEnvironmentBlock(cfg);

    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(
            launchApp.c_str(),
            cmdBuf.data(),
            NULL, NULL, FALSE,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            envBlock.data(),
            workDir.empty() ? NULL : workDir.c_str(),
            &si, &pi)) {
        DWORD err = GetLastError();
        outError = "CreateProcessW failed (error " + std::to_string(err) + ")";
        return false;
    }

    outPid = pi.dwProcessId;
    bool target64 = IsPid64Bit(pi.dwProcessId);
    std::wstring dllPath = exeDir + (target64 ? L"ghost_core_x64.dll" : L"ghost_core_x86.dll");

    // G-04: never resume a target that is not proxied — it would silently leak
    // traffic outside the proxy. Kill the suspended process instead.
    if (GetFileAttributesW(dllPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        outPid = 0;
        outError = "Core DLL not found: " + WideToUtf8(dllPath) + " (target was not started)";
        return false;
    }

    if (!InjectDllExW(pi.dwProcessId, dllPath.c_str(), false)) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        outError = "DLL injection failed for PID " + std::to_string(outPid) +
                   "; the target was terminated to avoid unproxied traffic "
                   "(try running as Administrator)";
        outPid = 0;
        return false;
    }

    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

bool LaunchProxyTerminal(bool usePowerShell, const ProxyLaunchConfig& cfg, DWORD& outPid, std::string& outError) {
    wchar_t sysDir[MAX_PATH] = {};
    GetSystemDirectoryW(sysDir, MAX_PATH);
    std::wstring exePath;
    if (usePowerShell) {
        // Prefer pwsh.exe if installed, otherwise Windows PowerShell
        wchar_t pwshPath[MAX_PATH] = {};
        if (SearchPathW(NULL, L"pwsh.exe", NULL, MAX_PATH, pwshPath, NULL) > 0) {
            exePath = pwshPath;
        } else {
            exePath = std::wstring(sysDir) + L"\\WindowsPowerShell\\v1.0\\powershell.exe";
        }
    } else {
        exePath = std::wstring(sysDir) + L"\\cmd.exe";
    }

    std::wstring args = usePowerShell ? L"-NoExit" : L"/K echo Ghost Proxifier Proxy Terminal Ready";
    std::wstring cmdLine = L"\"" + exePath + L"\" " + args;
    std::vector<wchar_t> cmdBuf(cmdLine.begin(), cmdLine.end());
    cmdBuf.push_back(L'\0');

    std::wstring exeDir = GetExeDirectory();
    std::lock_guard<std::mutex> injectLock(g_injectMutex);
    WriteDllConfigFile(exeDir, cfg);  // non-fatal: env block takes precedence
    std::vector<wchar_t> envBlock = BuildChildEnvironmentBlock(cfg);

    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(
            exePath.c_str(),
            cmdBuf.data(),
            NULL, NULL, FALSE,
            CREATE_NEW_CONSOLE | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            envBlock.data(),
            NULL,
            &si, &pi)) {
        outError = "Failed to launch terminal (error " + std::to_string(GetLastError()) + ")";
        return false;
    }

    outPid = pi.dwProcessId;
    bool target64 = IsPid64Bit(pi.dwProcessId);
    std::wstring dllPath = exeDir + (target64 ? L"ghost_core_x64.dll" : L"ghost_core_x86.dll");
    if (GetFileAttributesW(dllPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        outPid = 0;
        outError = "Core DLL not found: " + WideToUtf8(dllPath) + " (terminal was not started)";
        return false;
    }

    if (!InjectDllExW(pi.dwProcessId, dllPath.c_str(), false)) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        outError = "Terminal injection failed (PID " + std::to_string(outPid) +
                   "); the terminal was closed to avoid unproxied traffic";
        outPid = 0;
        return false;
    }

    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

// C-06: eject deactivates Ghost in place (all hooks off, DLL kept resident)
// through the named-event control channel. A remote FreeLibrary is never used:
// threads inside hook or worker code would crash when the code is unmapped.
bool EjectProcessByPid(DWORD pid, std::string& outError) {
    if (!IsDllLoadedW(pid, L"ghost_core")) {
        outError = "ghost_core not loaded in PID " + std::to_string(pid);
        return false;
    }
    if (ghostctl::IsDeactivated(pid)) return true;  // already ejected
    switch (ghostctl::RequestStop(pid, 5000)) {
    case ghostctl::Result::Ok:
        return true;
    case ghostctl::Result::Timeout:
        outError = "PID " + std::to_string(pid) + " did not acknowledge the eject request within 5 s";
        return false;
    default:
        outError = "PID " + std::to_string(pid) +
                   " has no Ghost control channel (older core DLL, sandboxed or elevated process); "
                   "restart the process to remove the proxy";
        return false;
    }
}

bool TerminateProcessByPid(DWORD pid, std::string& outError) {
    HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (!h) {
        outError = "Cannot open PID " + std::to_string(pid) + " for termination";
        return false;
    }
    BOOL ok = TerminateProcess(h, 1);
    DWORD err = GetLastError();
    CloseHandle(h);
    if (!ok) {
        outError = "TerminateProcess failed (error " + std::to_string(err) + ")";
        return false;
    }
    return true;
}

ResolvedShortcut ResolveWindowsShortcut(const std::wstring& lnkPath) {
    ResolvedShortcut res;
    HRESULT coHr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IShellLinkW* psl = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, IID_IShellLinkW, (void**)&psl);
    if (FAILED(hr) || !psl) {
        if (SUCCEEDED(coHr)) CoUninitialize();
        return res;
    }

    IPersistFile* ppf = nullptr;
    hr = psl->QueryInterface(IID_IPersistFile, (void**)&ppf);
    if (SUCCEEDED(hr) && ppf) {
        if (SUCCEEDED(ppf->Load(lnkPath.c_str(), STGM_READ))) {
            wchar_t target[MAX_PATH] = {};
            wchar_t args[1024] = {};
            wchar_t dir[MAX_PATH] = {};
            if (SUCCEEDED(psl->GetPath(target, MAX_PATH, NULL, SLGP_RAWPATH)) && target[0]) {
                psl->GetArguments(args, 1024);
                psl->GetWorkingDirectory(dir, MAX_PATH);
                res.ok = true;
                res.targetPath = target;
                res.args = args;
                res.workDir = dir;
            }
        }
        ppf->Release();
    }
    psl->Release();
    if (SUCCEEDED(coHr)) CoUninitialize();
    return res;
}

static bool IsNoisyExecutableName(const std::wstring& lowerName) {
    const wchar_t* kNoise[] = {
        L"unins", L"uninstall", L"setup", L"update", L"updater",
        L"crashpad", L"crashreporter", L"squirrel", L"elevate",
        L"helper", L"maintenanceservice", L"createdump", L"vc_redist"
    };
    for (const wchar_t* kw : kNoise) {
        if (lowerName.find(kw) != std::wstring::npos) return true;
    }
    return false;
}

static bool EndsWithCaseInsensitive(const std::wstring& s, const std::wstring& suffix) {
    if (s.size() < suffix.size()) return false;
    std::wstring tail = ToLowerWide(s.substr(s.size() - suffix.size()));
    return tail == suffix;
}

static std::wstring StripExtension(const std::wstring& name) {
    size_t dot = name.find_last_of(L'.');
    return (dot != std::wstring::npos) ? name.substr(0, dot) : name;
}

static void ScanDirectoryForApps(
    const std::wstring& dir,
    const std::string& sourceLabel,
    int maxDepth,
    bool scanExeDirectly,
    std::vector<DiscoveredAppItem>& out,
    std::map<std::wstring, size_t>& dedupIndex) {
    if (dir.empty() || maxDepth < 0 || out.size() >= 180) return;

    WIN32_FIND_DATAW fd = {};
    HANDLE hFind = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE) return;

    do {
        std::wstring fileName(fd.cFileName);
        if (fileName == L"." || fileName == L"..") continue;
        std::wstring fullPath = dir + L"\\" + fileName;

        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (maxDepth > 0) {
                ScanDirectoryForApps(fullPath, sourceLabel, maxDepth - 1, scanExeDirectly, out, dedupIndex);
            }
            continue;
        }

        std::wstring targetExe;
        std::wstring targetArgs;
        std::wstring displayName;

        if (EndsWithCaseInsensitive(fileName, L".lnk")) {
            ResolvedShortcut rs = ResolveWindowsShortcut(fullPath);
            if (!rs.ok || !EndsWithCaseInsensitive(rs.targetPath, L".exe")) continue;
            targetExe = rs.targetPath;
            targetArgs = rs.args;
            displayName = StripExtension(fileName);
        } else if (scanExeDirectly && EndsWithCaseInsensitive(fileName, L".exe")) {
            targetExe = fullPath;
            displayName = StripExtension(fileName);
        } else {
            continue;
        }

        DWORD attr = GetFileAttributesW(targetExe.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) continue;

        std::wstring exeNameLower = ToLowerWide(GetFileNameFromPath(targetExe));
        if (IsNoisyExecutableName(exeNameLower) || IsNoisyExecutableName(ToLowerWide(displayName))) {
            continue;
        }

        std::wstring dedupKey = ToLowerWide(targetExe) + L"|" + ToLowerWide(targetArgs);
        if (dedupIndex.find(dedupKey) != dedupIndex.end()) continue;

        DiscoveredAppItem item;
        item.name = WideToUtf8(displayName);
        item.path = WideToUtf8(targetExe);
        item.args = WideToUtf8(targetArgs);
        item.source = sourceLabel;
        item.icon = ExtractIconDataUri(targetExe);
        dedupIndex[dedupKey] = out.size();
        out.push_back(std::move(item));
        if (out.size() >= 180) break;
    } while (FindNextFileW(hFind, &fd));

    FindClose(hFind);
}

static std::wstring ReadRegStringW(HKEY hKey, const wchar_t* valueName) {
    DWORD type = 0;
    DWORD cb = 0;
    if (RegQueryValueExW(hKey, valueName, NULL, &type, NULL, &cb) != ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ) || cb < sizeof(wchar_t)) {
        return L"";
    }
    std::wstring buf(cb / sizeof(wchar_t), L'\0');
    if (RegQueryValueExW(hKey, valueName, NULL, &type, (LPBYTE)&buf[0], &cb) != ERROR_SUCCESS) {
        return L"";
    }
    while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
    if (type == REG_EXPAND_SZ && !buf.empty()) {
        wchar_t exp[MAX_PATH] = {};
        if (ExpandEnvironmentStringsW(buf.c_str(), exp, MAX_PATH) > 0) return exp;
    }
    return buf;
}

static std::wstring CleanIconOrExePathW(std::wstring raw) {
    while (!raw.empty() && (raw.front() == L' ' || raw.front() == L'\t')) raw.erase(raw.begin());
    while (!raw.empty() && (raw.back() == L' ' || raw.back() == L'\t')) raw.pop_back();
    if (raw.empty()) return L"";
    if (raw.front() == L'"') {
        size_t endQ = raw.find(L'"', 1);
        if (endQ != std::wstring::npos) {
            raw = raw.substr(1, endQ - 1);
        } else {
            raw.erase(raw.begin());
        }
    } else {
        size_t comma = raw.rfind(L',');
        if (comma != std::wstring::npos) {
            bool allDigits = true;
            for (size_t i = comma + 1; i < raw.size(); ++i) {
                wchar_t c = raw[i];
                if (c != L'-' && (c < L'0' || c > L'9')) { allDigits = false; break; }
            }
            if (allDigits && comma + 1 < raw.size()) raw = raw.substr(0, comma);
        }
    }
    if (!EndsWithCaseInsensitive(raw, L".exe")) return L"";
    DWORD attr = GetFileAttributesW(raw.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) return L"";
    return raw;
}

static void ScanUninstallRegistryHive(
    HKEY rootHive,
    REGSAM viewFlag,
    std::vector<DiscoveredAppItem>& out,
    std::map<std::wstring, size_t>& dedupIndex) {
    HKEY hUninstall = NULL;
    if (RegOpenKeyExW(rootHive,
            L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            0, KEY_READ | viewFlag, &hUninstall) != ERROR_SUCCESS) {
        return;
    }

    for (DWORD idx = 0; out.size() < 260; ++idx) {
        wchar_t subName[256] = {};
        DWORD subLen = 256;
        if (RegEnumKeyExW(hUninstall, idx, subName, &subLen, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) {
            break;
        }
        HKEY hSub = NULL;
        if (RegOpenKeyExW(hUninstall, subName, 0, KEY_READ | viewFlag, &hSub) != ERROR_SUCCESS) {
            continue;
        }

        std::wstring displayName = ReadRegStringW(hSub, L"DisplayName");
        std::wstring displayIcon = ReadRegStringW(hSub, L"DisplayIcon");
        std::wstring installLoc = ReadRegStringW(hSub, L"InstallLocation");
        DWORD sysComp = 0;
        DWORD cbComp = sizeof(sysComp);
        bool isSysComp = (RegQueryValueExW(hSub, L"SystemComponent", NULL, NULL, (LPBYTE)&sysComp, &cbComp) == ERROR_SUCCESS && sysComp == 1);
        RegCloseKey(hSub);

        if (isSysComp || displayName.empty() || IsNoisyExecutableName(ToLowerWide(displayName))) {
            continue;
        }

        std::wstring exePath = CleanIconOrExePathW(displayIcon);
        if (exePath.empty() && !installLoc.empty()) {
            while (!installLoc.empty() && (installLoc.back() == L'\\' || installLoc.back() == L'/')) {
                installLoc.pop_back();
            }
            DWORD dirAttr = GetFileAttributesW(installLoc.c_str());
            if (dirAttr != INVALID_FILE_ATTRIBUTES && (dirAttr & FILE_ATTRIBUTE_DIRECTORY)) {
                WIN32_FIND_DATAW fd = {};
                HANDLE hf = FindFirstFileW((installLoc + L"\\*.exe").c_str(), &fd);
                if (hf != INVALID_HANDLE_VALUE) {
                    std::wstring bestCandidate;
                    std::wstring nameLower = ToLowerWide(displayName);
                    do {
                        std::wstring fn = fd.cFileName;
                        std::wstring fnLower = ToLowerWide(fn);
                        if (IsNoisyExecutableName(fnLower)) continue;
                        std::wstring stem = ToLowerWide(StripExtension(fn));
                        if (nameLower.find(stem) != std::wstring::npos || stem.find(nameLower) != std::wstring::npos) {
                            bestCandidate = installLoc + L"\\" + fn;
                            break;
                        }
                        if (bestCandidate.empty()) bestCandidate = installLoc + L"\\" + fn;
                    } while (FindNextFileW(hf, &fd));
                    FindClose(hf);
                    exePath = bestCandidate;
                }
            }
        }

        if (exePath.empty()) continue;
        std::wstring exeLower = ToLowerWide(GetFileNameFromPath(exePath));
        if (IsNoisyExecutableName(exeLower)) continue;

        // Avoid cluttering the list with generic system hosts.
        if (exeLower == L"msiexec.exe" || exeLower == L"rundll32.exe" ||
            exeLower == L"cmd.exe" || exeLower == L"powershell.exe") {
            continue;
        }

        std::wstring dedupKey = ToLowerWide(exePath) + L"|";
        if (dedupIndex.find(dedupKey) != dedupIndex.end()) continue;

        DiscoveredAppItem item;
        item.name = WideToUtf8(displayName);
        item.path = WideToUtf8(exePath);
        item.source = "注册表安装";
        item.icon = ExtractIconDataUri(exePath);
        dedupIndex[dedupKey] = out.size();
        out.push_back(std::move(item));
    }
    RegCloseKey(hUninstall);
}

std::vector<DiscoveredAppItem> ScanInstalledApps() {
    HRESULT coHr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    std::vector<DiscoveredAppItem> out;
    std::map<std::wstring, size_t> dedupIndex;

    auto getSpecialDir = [](int csidl) -> std::wstring {
        wchar_t buf[MAX_PATH] = {};
        if (SUCCEEDED(SHGetFolderPathW(NULL, csidl, NULL, 0, buf))) {
            return buf;
        }
        return L"";
    };

    ScanDirectoryForApps(getSpecialDir(CSIDL_DESKTOPDIRECTORY), "桌面", 0, false, out, dedupIndex);
    ScanDirectoryForApps(getSpecialDir(CSIDL_COMMON_DESKTOPDIRECTORY), "公共桌面", 0, false, out, dedupIndex);
    ScanDirectoryForApps(getSpecialDir(CSIDL_PROGRAMS), "开始菜单", 3, false, out, dedupIndex);
    ScanDirectoryForApps(getSpecialDir(CSIDL_COMMON_PROGRAMS), "公共开始菜单", 3, false, out, dedupIndex);

    std::wstring localAppData = getSpecialDir(CSIDL_LOCAL_APPDATA);
    if (!localAppData.empty()) {
        ScanDirectoryForApps(localAppData + L"\\Programs", "本地安装", 2, true, out, dedupIndex);
    }

    ScanUninstallRegistryHive(HKEY_CURRENT_USER, 0, out, dedupIndex);
    ScanUninstallRegistryHive(HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, out, dedupIndex);
    ScanUninstallRegistryHive(HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY, out, dedupIndex);

    for (auto& uwpItem : ScanUwpAppsViaHelper()) {
        std::wstring dedupKey = ToLowerWide(Utf8ToWide(uwpItem.path)) + L"|";
        if (dedupIndex.find(dedupKey) == dedupIndex.end()) {
            dedupIndex[dedupKey] = out.size();
            out.push_back(std::move(uwpItem));
        }
    }

    std::sort(out.begin(), out.end(), [](const DiscoveredAppItem& a, const DiscoveredAppItem& b) {
        return _stricmp(a.name.c_str(), b.name.c_str()) < 0;
    });

    if (SUCCEEDED(coHr)) CoUninitialize();
    return out;
}

std::vector<DiscoveredAppItem> ScanUwpAppsViaHelper() {
    std::vector<DiscoveredAppItem> out;
    std::wstring helper = GetExeDirectory() + L"ghost_launcher_uwp.exe";
    if (GetFileAttributesW(helper.c_str()) == INVALID_FILE_ATTRIBUTES) return out;

    wchar_t tmpDir[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmpDir);
    std::wstring outFile = std::wstring(tmpDir) + L"ghost_uwp_apps_" + std::to_wstring(GetTickCount64()) + L".json";

    std::wstring cmd = L"\"" + helper + L"\" --discover --out \"" + outFile + L"\"";
    std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
    cmdBuf.push_back(L'\0');

    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};
    if (CreateProcessW(helper.c_str(), cmdBuf.data(), NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 8000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }

    std::ifstream f(outFile.c_str(), std::ios::binary);
    if (f.is_open()) {
        try {
            nlohmann::json arr = nlohmann::json::parse(f);
            if (arr.is_array()) {
                for (const auto& el : arr) {
                    if (!el.is_object()) continue;
                    std::string name = el.value("name", "");
                    std::string aumid = el.value("aumid", "");
                    if (name.empty() || aumid.empty()) continue;
                    DiscoveredAppItem item;
                    item.name = name;
                    item.path = "uwp:" + aumid;
                    item.source = "微软商店";
                    out.push_back(std::move(item));
                }
            }
        } catch (...) {
        }
        f.close();
    }
    DeleteFileW(outFile.c_str());
    return out;
}

ServiceStatusInfo QueryWatchdogServiceStatus() {
    ServiceStatusInfo info;
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (scm) {
        SC_HANDLE svc = OpenServiceW(scm, L"GhostProxifier", SERVICE_QUERY_STATUS);
        if (svc) {
            info.installed = true;
            SERVICE_STATUS_PROCESS ssp = {};
            DWORD needed = 0;
            if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &needed)) {
                info.running = (ssp.dwCurrentState == SERVICE_RUNNING);
            }
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }

    if (info.running && WaitNamedPipeW(L"\\\\.\\pipe\\GhostProxifier_Broker", 20)) {
        HANDLE hp = CreateFileW(L"\\\\.\\pipe\\GhostProxifier_Broker", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (hp != INVALID_HANDLE_VALUE) {
            const char* ping = "PING\n";
            DWORD written = 0, readBytes = 0;
            char resp[64] = {};
            if (WriteFile(hp, ping, (DWORD)strlen(ping), &written, NULL) &&
                ReadFile(hp, resp, sizeof(resp) - 1, &readBytes, NULL) &&
                strncmp(resp, "OK", 2) == 0) {
                info.brokerConnected = true;
            }
            CloseHandle(hp);
        }
    }
    return info;
}

bool InstallOrUninstallWatchdogService(bool install, std::string& outError) {
    std::wstring dir = GetExeDirectory();
    std::wstring watchdog = dir + L"ghost_watchdog.exe";
    if (GetFileAttributesW(watchdog.c_str()) == INVALID_FILE_ATTRIBUTES) {
        outError = "未找到 ghost_watchdog.exe";
        return false;
    }
    std::wstring cleanDir = dir;
    while (!cleanDir.empty() && (cleanDir.back() == L'\\' || cleanDir.back() == L'/')) cleanDir.pop_back();
    std::wstring params = install
        ? (L"--install-service --source-dir \"" + cleanDir + L"\"")
        : L"--uninstall-service";

    SHELLEXECUTEINFOW sei = { sizeof(sei) };
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = L"runas";
    sei.lpFile = watchdog.c_str();
    sei.lpParameters = params.c_str();
    sei.nShow = SW_HIDE;
    if (!ShellExecuteExW(&sei) || !sei.hProcess) {
        DWORD err = GetLastError();
        outError = (err == ERROR_CANCELLED) ? "用户取消了管理员授权" : ("提权启动失败 (error " + std::to_string(err) + ")");
        return false;
    }
    WaitForSingleObject(sei.hProcess, 15000);
    DWORD exitCode = 1;
    GetExitCodeProcess(sei.hProcess, &exitCode);
    CloseHandle(sei.hProcess);
    if (exitCode != 0) {
        outError = "服务操作失败 (code " + std::to_string(exitCode) + ")";
        return false;
    }
    return true;
}

bool StartOrStopWatchdogService(bool start, std::string& outError) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) {
        outError = "无法打开服务管理器";
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, L"GhostProxifier", SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (!svc) {
        CloseServiceHandle(scm);
        outError = "服务尚未安装";
        return false;
    }
    bool ok = false;
    if (start) {
        if (StartServiceW(svc, 0, NULL) || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING) {
            ok = true;
        } else {
            // Standard users typically lack SERVICE_START ACL; re-apply via elevated watchdog.
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return InstallOrUninstallWatchdogService(true, outError);
        }
    } else {
        SERVICE_STATUS ss = {};
        if (ControlService(svc, SERVICE_CONTROL_STOP, &ss)) {
            ok = true;
        } else if (GetLastError() == ERROR_ACCESS_DENIED) {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            outError = "停止系统服务需要管理员权限（或可直接点击卸载服务）";
            return false;
        } else {
            outError = "停止服务失败 (error " + std::to_string(GetLastError()) + ")";
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

std::wstring ShowOpenTargetFileDialog(HWND owner) {
    wchar_t fileBuf[MAX_PATH] = {};
    OPENFILENAMEW ofn = { sizeof(ofn) };
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = L"可执行文件与快捷方式 (*.exe;*.lnk)\0*.exe;*.lnk\0应用程序 (*.exe)\0*.exe\0快捷方式 (*.lnk)\0*.lnk\0";
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NODEREFERENCELINKS;
    if (GetOpenFileNameW(&ofn)) {
        return fileBuf;
    }
    return L"";
}

// ---- Icon Extraction to PNG Base64 ----

static std::string Base64Encode(const BYTE* data, size_t len) {
    static const char kTable[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t b = (uint32_t)data[i] << 16;
        if (i + 1 < len) b |= (uint32_t)data[i + 1] << 8;
        if (i + 2 < len) b |= (uint32_t)data[i + 2];
        out.push_back(kTable[(b >> 18) & 0x3F]);
        out.push_back(kTable[(b >> 12) & 0x3F]);
        out.push_back((i + 1 < len) ? kTable[(b >> 6) & 0x3F] : '=');
        out.push_back((i + 2 < len) ? kTable[b & 0x3F] : '=');
    }
    return out;
}

static bool GetPngEncoderClsid(CLSID* outClsid) {
    UINT num = 0, size = 0;
    Gdiplus::GetImageEncodersSize(&num, &size);
    if (size == 0) return false;
    std::vector<BYTE> buf(size);
    auto* pInfo = (Gdiplus::ImageCodecInfo*)buf.data();
    Gdiplus::GetImageEncoders(num, size, pInfo);
    for (UINT i = 0; i < num; ++i) {
        if (wcscmp(pInfo[i].MimeType, L"image/png") == 0) {
            *outClsid = pInfo[i].Clsid;
            return true;
        }
    }
    return false;
}

std::string ExtractIconDataUri(const std::wstring& exePath) {
    if (exePath.empty() || IsUwpTargetPathW(exePath)) return "";
    static std::mutex s_iconMutex;
    static std::map<std::wstring, std::string> s_iconCache;

    std::wstring key = ToLowerWide(exePath);
    {
        std::lock_guard<std::mutex> lock(s_iconMutex);
        auto it = s_iconCache.find(key);
        if (it != s_iconCache.end()) return it->second;
    }

    SHFILEINFOW sfi = {};
    if (!SHGetFileInfoW(exePath.c_str(), 0, &sfi, sizeof(sfi), SHGFI_ICON | SHGFI_LARGEICON) || !sfi.hIcon) {
        return "";
    }

    std::string uri;
    CLSID pngClsid;
    if (GetPngEncoderClsid(&pngClsid)) {
        ICONINFO ii = {};
        if (GetIconInfo(sfi.hIcon, &ii)) {
            BITMAP bm = {};
            if (ii.hbmColor && GetObjectW(ii.hbmColor, sizeof(bm), &bm)) {
                Gdiplus::Bitmap bmp(bm.bmWidth, bm.bmHeight, PixelFormat32bppARGB);
                Gdiplus::BitmapData data;
                Gdiplus::Rect rect(0, 0, bm.bmWidth, bm.bmHeight);
                if (bmp.LockBits(&rect, Gdiplus::ImageLockModeWrite, PixelFormat32bppARGB, &data) == Gdiplus::Ok) {
                    HDC hdc = GetDC(NULL);
                    BITMAPINFO bi = {};
                    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                    bi.bmiHeader.biWidth = bm.bmWidth;
                    bi.bmiHeader.biHeight = -bm.bmHeight; // top-down
                    bi.bmiHeader.biPlanes = 1;
                    bi.bmiHeader.biBitCount = 32;
                    bi.bmiHeader.biCompression = BI_RGB;
                    GetDIBits(hdc, ii.hbmColor, 0, bm.bmHeight, data.Scan0, &bi, DIB_RGB_COLORS);
                    ReleaseDC(NULL, hdc);
                    bmp.UnlockBits(&data);

                    IStream* pStream = nullptr;
                    if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &pStream)) && pStream) {
                        if (bmp.Save(pStream, &pngClsid, NULL) == Gdiplus::Ok) {
                            HGLOBAL hMem = NULL;
                            if (SUCCEEDED(GetHGlobalFromStream(pStream, &hMem)) && hMem) {
                                SIZE_T sz = GlobalSize(hMem);
                                void* ptr = GlobalLock(hMem);
                                if (ptr && sz > 0) {
                                    uri = "data:image/png;base64," + Base64Encode((const BYTE*)ptr, sz);
                                    GlobalUnlock(hMem);
                                }
                            }
                        }
                        pStream->Release();
                    }
                }
            }
            if (ii.hbmColor) DeleteObject(ii.hbmColor);
            if (ii.hbmMask) DeleteObject(ii.hbmMask);
        }
    }
    DestroyIcon(sfi.hIcon);

    std::lock_guard<std::mutex> lock(s_iconMutex);
    s_iconCache[key] = uri;
    return uri;
}
