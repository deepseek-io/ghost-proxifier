#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <shellapi.h>
#include <aclapi.h>
#include <algorithm>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")

#define GHOST_INJECTOR_EXPORTS
#include "ghost_injector.h"
#include "ghost_control.h"

static std::wstring GetSiblingExecutablePath(const wchar_t* exeName) {
    wchar_t modulePath[MAX_PATH] = { 0 };
    if (!GetModuleFileNameW(NULL, modulePath, MAX_PATH)) {
        return exeName;
    }

    std::wstring path = modulePath;
    size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos) {
        return exeName;
    }
    return path.substr(0, pos + 1) + exeName;
}

// C-13: one timeout budget for every injection path. The launcher waits
// kRemoteLoadTimeoutMs on its remote thread, so we must wait longer on it.
static const DWORD kRemoteLoadTimeoutMs = 10000;
static const DWORD kLauncherTimeoutMs   = 15000;

// Exit code only counts once the launcher has really exited; a timed-out
// wait used to read STILL_ACTIVE and trigger another (elevated) attempt.
static bool WaitLauncherSucceeded(HANDLE hProcess, DWORD* outExitCode) {
    if (outExitCode) *outExitCode = 1;
    if (WaitForSingleObject(hProcess, kLauncherTimeoutMs) != WAIT_OBJECT_0) return false;
    DWORD exitCode = 1;
    if (!GetExitCodeProcess(hProcess, &exitCode)) return false;
    if (outExitCode) *outExitCode = exitCode;
    return exitCode == 0;
}

static bool IsCurrentProcessElevated() {
    HANDLE hToken = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) return false;
    TOKEN_ELEVATION elev = {};
    DWORD len = 0;
    bool elevated = false;
    if (GetTokenInformation(hToken, TokenElevation, &elev, sizeof(elev), &len)) {
        elevated = (elev.TokenIsElevated != 0);
    }
    CloseHandle(hToken);
    return elevated;
}

static bool IsProcessAlive(DWORD pid) {
    if (pid == 0) return false;
    HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (!h) {
        // Access denied means the process exists at higher/protected privilege.
        return GetLastError() == ERROR_ACCESS_DENIED;
    }
    bool alive = (WaitForSingleObject(h, 0) == WAIT_TIMEOUT);
    CloseHandle(h);
    return alive;
}

static void EnsureAppContainerReadAcl(const std::wstring& filePath, DWORD accessMask) {
    static std::mutex s_aclMutex;
    static std::set<std::wstring> s_granted;

    std::wstring key = filePath;
    std::transform(key.begin(), key.end(), key.begin(), ::towlower);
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
    if (GetNamedSecurityInfoW(filePath.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
            NULL, NULL, &pOldDacl, NULL, &pSd) != ERROR_SUCCESS) {
        return;
    }

    EXPLICIT_ACCESSW ea = {};
    ea.grfAccessPermissions = accessMask;
    ea.grfAccessMode = GRANT_ACCESS;
    ea.grfInheritance = NO_INHERITANCE;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    ea.Trustee.ptstrName = (LPWSTR)sidBuf;

    PACL pNewDacl = NULL;
    if (SetEntriesInAclW(1, &ea, pOldDacl, &pNewDacl) == ERROR_SUCCESS && pNewDacl) {
        SetNamedSecurityInfoW((LPWSTR)filePath.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
            NULL, NULL, pNewDacl, NULL);
        LocalFree(pNewDacl);
    }
    if (pSd) LocalFree(pSd);
}

static std::string WideToUtf8Simple(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), NULL, 0, NULL, NULL);
    if (n <= 0) return "";
    std::string out((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &out[0], n, NULL, NULL);
    return out;
}

static bool TryBrokerInjectW(DWORD pid, const wchar_t* dllPath) {
    const wchar_t* kPipeName = L"\\\\.\\pipe\\GhostProxifier_Broker";
    if (!WaitNamedPipeW(kPipeName, 120)) return false;

    HANDLE hPipe = CreateFileW(
        kPipeName, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (hPipe == INVALID_HANDLE_VALUE) return false;

    std::string req = "INJECT " + std::to_string(pid) + " " + WideToUtf8Simple(dllPath) + "\n";
    DWORD written = 0;
    bool ok = false;
    if (WriteFile(hPipe, req.data(), (DWORD)req.size(), &written, NULL) && written == req.size()) {
        char resp[256] = {};
        DWORD readBytes = 0;
        if (ReadFile(hPipe, resp, sizeof(resp) - 1, &readBytes, NULL) && readBytes > 0) {
            if (strncmp(resp, "OK", 2) == 0) ok = true;
        }
    }
    CloseHandle(hPipe);
    return ok;
}

static bool RunLauncherInjector(DWORD pid, const wchar_t* dllPath, bool targetIsWow64, bool elevated, DWORD* outExitCode) {
    if (outExitCode) *outExitCode = 1;
    std::wstring launcherPath = GetSiblingExecutablePath(targetIsWow64 ? L"ghost_launcher_x86.exe" : L"ghost_launcher_x64.exe");
    std::wstring params = std::to_wstring(pid) + L" \"" + dllPath + L"\"";

    if (elevated) {
        SHELLEXECUTEINFOW sei = { sizeof(sei) };
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = L"runas";
        sei.lpFile = launcherPath.c_str();
        sei.lpParameters = params.c_str();
        sei.nShow = SW_HIDE;

        if (!ShellExecuteExW(&sei) || !sei.hProcess) {
            if (outExitCode) *outExitCode = 2;
            return false;
        }

        bool ok = WaitLauncherSucceeded(sei.hProcess, outExitCode);
        CloseHandle(sei.hProcess);
        return ok;
    }

    std::wstring cmd = L"\"" + launcherPath + L"\" " + params;
    std::vector<wchar_t> cmdBuffer(cmd.begin(), cmd.end());
    cmdBuffer.push_back(L'\0');

    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    if (!CreateProcessW(NULL, cmdBuffer.data(), NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        return false;
    }

    bool ok = WaitLauncherSucceeded(pi.hProcess, outExitCode);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return ok;
}

static void EnableDebugPrivilege() {
    HANDLE hToken;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken))
        return;

    TOKEN_PRIVILEGES tp;
    LUID luid;
    if (LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &luid)) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), NULL, NULL);
    }
    CloseHandle(hToken);
}

static bool DirectInjectDllW(DWORD pid, const wchar_t* dllPath, DWORD* outResult) {
    if (outResult) *outResult = 1;
    EnableDebugPrivilege();
    HANDLE h = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
        FALSE, pid);
    if (!h) {
        DWORD err = GetLastError();
        if (outResult) *outResult = (err == ERROR_ACCESS_DENIED) ? 2 : 10;
        return false;
    }

    // C-18: LoadLibraryW + UTF-16 path (no lossy CP_ACP conversion).
    void* loadLibraryAddr = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryW");
    if (!loadLibraryAddr) {
        CloseHandle(h);
        if (outResult) *outResult = 3;
        return false;
    }

    SIZE_T pathBytes = (wcslen(dllPath) + 1) * sizeof(wchar_t);
    void* m = VirtualAllocEx(h, NULL, pathBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!m) {
        CloseHandle(h);
        if (outResult) *outResult = 4;
        return false;
    }

    if (!WriteProcessMemory(h, m, dllPath, pathBytes, NULL)) {
        VirtualFreeEx(h, m, 0, MEM_RELEASE);
        CloseHandle(h);
        if (outResult) *outResult = 5;
        return false;
    }

    HANDLE t = CreateRemoteThread(h, NULL, 0, (LPTHREAD_START_ROUTINE)loadLibraryAddr, m, 0, NULL);
    if (t) {
        DWORD waitResult = WaitForSingleObject(t, kRemoteLoadTimeoutMs);
        DWORD loadResult = 0;
        bool ok = waitResult == WAIT_OBJECT_0 &&
                  GetExitCodeThread(t, &loadResult) &&
                  loadResult != 0;
        CloseHandle(t);
        // C-13: never free the path while the remote thread may still read it.
        if (waitResult == WAIT_OBJECT_0) VirtualFreeEx(h, m, 0, MEM_RELEASE);
        CloseHandle(h);
        if (outResult) *outResult = ok ? 0 : (waitResult == WAIT_TIMEOUT ? 9 : 8);
        return ok;
    }

    VirtualFreeEx(h, m, 0, MEM_RELEASE);
    CloseHandle(h);
    if (outResult) *outResult = 6;
    return false;
}

extern "C" {

GHOST_API bool IsDllLoadedW(DWORD pid, const wchar_t* dllName) {
    if (pid == 0 || pid == GetCurrentProcessId()) return false;

    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hProcess) return false;

    HMODULE hMods[1024];
    DWORD cbNeeded;
    bool found = false;

    // Use EnumProcessModulesEx to handle both 32-bit and 64-bit modules
    if (EnumProcessModulesEx(hProcess, hMods, sizeof(hMods), &cbNeeded, LIST_MODULES_ALL)) {
        for (unsigned int i = 0; i < (cbNeeded / sizeof(HMODULE)); i++) {
            wchar_t szModName[MAX_PATH];
            if (GetModuleFileNameExW(hProcess, hMods[i], szModName, sizeof(szModName)/sizeof(wchar_t))) {
                std::wstring modName(szModName);
                std::transform(modName.begin(), modName.end(), modName.begin(), ::tolower);
                
                std::wstring searchName(dllName);
                std::transform(searchName.begin(), searchName.end(), searchName.begin(), ::tolower);

                // Check for both the requested name AND our common core names
                if (modName.find(searchName) != std::wstring::npos || 
                    modName.find(L"ghost_core_x64.dll") != std::wstring::npos ||
                    modName.find(L"ghost_core_x86.dll") != std::wstring::npos ||
                    modName.find(L"ghost_core.dll") != std::wstring::npos) {
                    found = true;
                    break;
                }
            }
        }
    }
    CloseHandle(hProcess);
    return found;
}

GHOST_API bool InjectDllExW(DWORD pid, const wchar_t* dllPath, bool allowElevation) {
    if (!dllPath || pid == 0 || pid == GetCurrentProcessId()) return false;

    // Allow AppContainer / sandboxed child processes to read and load both core DLLs.
    EnsureAppContainerReadAcl(dllPath, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE);
    std::wstring dllDirStr(dllPath);
    size_t sep = dllDirStr.find_last_of(L"\\/");
    if (sep != std::wstring::npos) {
        std::wstring sibDir = dllDirStr.substr(0, sep + 1);
        std::wstring x64Dll = sibDir + L"ghost_core_x64.dll";
        std::wstring x86Dll = sibDir + L"ghost_core_x86.dll";
        if (GetFileAttributesW(x64Dll.c_str()) != INVALID_FILE_ATTRIBUTES) {
            EnsureAppContainerReadAcl(x64Dll, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE);
        }
        if (GetFileAttributesW(x86Dll.c_str()) != INVALID_FILE_ATTRIBUTES) {
            EnsureAppContainerReadAcl(x86Dll, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE);
        }
    }

    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) {
        DWORD err = GetLastError();
        if (err != ERROR_ACCESS_DENIED) {
            return false; // Target exited or invalid PID; never escalate.
        }
        if (TryBrokerInjectW(pid, dllPath)) return true;
        if (!allowElevation || IsCurrentProcessElevated()) {
            return false;
        }
        // Unable to inspect WOW64 without admin; try x64 elevated launcher only when permitted.
        DWORD elevExit = 1;
        return RunLauncherInjector(pid, dllPath, false, true, &elevExit);
    }

    // Safety check: Don't inject into Ghost's own processes
    wchar_t processPath[MAX_PATH] = { 0 };
    DWORD pathLen = MAX_PATH;
    if (QueryFullProcessImageNameW(h, 0, processPath, &pathLen)) {
        std::wstring wsPath(processPath, pathLen);
        std::transform(wsPath.begin(), wsPath.end(), wsPath.begin(), ::tolower);
        if (wsPath.find(L"ghost-proxifier.exe") != std::wstring::npos ||
            wsPath.find(L"ghost-proxifier-gui.exe") != std::wstring::npos ||
            wsPath.find(L"ghost_launcher_x64.exe") != std::wstring::npos ||
            wsPath.find(L"ghost_launcher_x86.exe") != std::wstring::npos ||
            wsPath.find(L"ghost_launcher_uwp.exe") != std::wstring::npos ||
            wsPath.find(L"ghost_watchdog.exe") != std::wstring::npos ||
            wsPath.find(L"ghost_updater.exe") != std::wstring::npos) {
            CloseHandle(h);
            return false;
        }
    }

    BOOL isWow64 = FALSE;
    IsWow64Process(h, &isWow64);
    CloseHandle(h);

    // C-13: a "failed" attempt may still have loaded the DLL (slow loader,
    // truncated 32-bit HMODULE exit code, launcher outliving our wait). Check
    // before every fallback so we neither inject twice nor raise a needless UAC.
    const wchar_t* dllName = wcsrchr(dllPath, L'\\');
    dllName = dllName ? dllName + 1 : dllPath;
    auto loaded = [&]() { return IsDllLoadedW(pid, dllName); };

    // C-06: an ejected Ghost stays resident but deactivated; re-activate it
    // (it re-reads ghost_config.ini) instead of loading a second copy.
    if (ghostctl::IsDeactivated(pid)) {
        if (ghostctl::RequestStart(pid, 5000) == ghostctl::Result::Ok) return true;
        return TryBrokerInjectW(pid, dllPath);
    }

    if (isWow64) {
        DWORD launcherExit = 1;
        if (RunLauncherInjector(pid, dllPath, true, false, &launcherExit) || loaded()) return true;
        if (launcherExit == 2 && (TryBrokerInjectW(pid, dllPath) || loaded())) return true;
        if (allowElevation && !IsCurrentProcessElevated() && launcherExit == 2 && IsProcessAlive(pid)) {
            return RunLauncherInjector(pid, dllPath, true, true, &launcherExit) || loaded();
        }
        return false;
    }

    DWORD directErr = 1;
    if (DirectInjectDllW(pid, dllPath, &directErr) || loaded()) return true;
    // Only retry via broker / launcher when the direct open hit access denied (not when the
    // target already exited or LoadLibraryW failed inside the target).
    if (directErr != 2) return false;
    if (TryBrokerInjectW(pid, dllPath) || loaded()) return true;

    DWORD launcherExit = 1;
    if (RunLauncherInjector(pid, dllPath, false, false, &launcherExit) || loaded()) return true;
    if (allowElevation && !IsCurrentProcessElevated() && launcherExit == 2 && IsProcessAlive(pid)) {
        return RunLauncherInjector(pid, dllPath, false, true, &launcherExit) || loaded();
    }
    return false;
}

GHOST_API bool InjectDllW(DWORD pid, const wchar_t* dllPath) {
    return InjectDllExW(pid, dllPath, true);
}

GHOST_API int GetInjectedProcessesW(DWORD* pids, int maxCount, const wchar_t* dllName) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe = { sizeof(pe) };
    int count = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (IsDllLoadedW(pe.th32ProcessID, dllName) &&
                !ghostctl::IsDeactivated(pe.th32ProcessID)) {
                if (count < maxCount) {
                    pids[count] = pe.th32ProcessID;
                }
                count++;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return count;
}

} // extern "C"
