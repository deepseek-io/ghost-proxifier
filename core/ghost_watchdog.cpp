#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsvc.h>
#include <aclapi.h>
#include <sddl.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <psapi.h>

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <cwchar>
#include <string>
#include <thread>
#include <vector>

#include "ghost_control.h"

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "shell32.lib")

namespace {

constexpr const wchar_t* kServiceName = L"GhostProxifier";
constexpr const wchar_t* kServiceDisplay = L"Ghost Proxifier Service";
constexpr const wchar_t* kBrokerPipeName = L"\\\\.\\pipe\\GhostProxifier_Broker";
constexpr DWORD kRemoteLoadTimeoutMs = 10000;
constexpr DWORD kLauncherTimeoutMs = 15000;

SERVICE_STATUS_HANDLE g_statusHandle = NULL;
SERVICE_STATUS g_serviceStatus = {};
HANDLE g_stopEvent = NULL;
std::atomic<bool> g_stopping{ false };

std::wstring GetOwnExePath() {
    wchar_t buf[MAX_PATH] = {};
    DWORD len = GetModuleFileNameW(NULL, buf, MAX_PATH);
    return std::wstring(buf, len);
}

std::wstring GetOwnDir() {
    std::wstring path = GetOwnExePath();
    size_t pos = path.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? L".\\" : path.substr(0, pos + 1);
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), NULL, 0);
    if (n <= 0) return L"";
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), NULL, 0, NULL, NULL);
    if (n <= 0) return "";
    std::string out((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &out[0], n, NULL, NULL);
    return out;
}

std::wstring NormalizeLowerPath(std::wstring p) {
    std::replace(p.begin(), p.end(), L'/', L'\\');
    if (!p.empty()) CharLowerBuffW(&p[0], (DWORD)p.size());
    return p;
}

void EnableDebugPrivilege() {
    HANDLE hToken = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        return;
    }
    TOKEN_PRIVILEGES tp = {};
    LUID luid = {};
    if (LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &luid)) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), NULL, NULL);
    }
    CloseHandle(hToken);
}

bool IsSelfOrGhostBinary(HANDLE hProc) {
    wchar_t path[MAX_PATH] = {};
    DWORD len = MAX_PATH;
    if (!QueryFullProcessImageNameW(hProc, 0, path, &len) || len == 0) return false;
    std::wstring low = NormalizeLowerPath(std::wstring(path, len));
    return low.find(L"ghost-proxifier.exe") != std::wstring::npos ||
           low.find(L"ghost-proxifier-gui.exe") != std::wstring::npos ||
           low.find(L"ghost_launcher_x64.exe") != std::wstring::npos ||
           low.find(L"ghost_launcher_x86.exe") != std::wstring::npos ||
           low.find(L"ghost_watchdog.exe") != std::wstring::npos ||
           low.find(L"ghost_updater.exe") != std::wstring::npos;
}

bool IsAllowedCoreDll(const std::wstring& requestedDll, std::wstring& outFullPath) {
    wchar_t full[MAX_PATH] = {};
    if (!GetFullPathNameW(requestedDll.c_str(), MAX_PATH, full, NULL)) return false;
    std::wstring reqNorm = NormalizeLowerPath(full);
    std::wstring ownDir = NormalizeLowerPath(GetOwnDir());
    if (reqNorm.size() <= ownDir.size() || reqNorm.compare(0, ownDir.size(), ownDir) != 0) {
        return false;
    }
    std::wstring fileName = reqNorm.substr(ownDir.size());
    if (fileName != L"ghost_core_x64.dll" && fileName != L"ghost_core_x86.dll") {
        return false;
    }
    DWORD attr = GetFileAttributesW(full);
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) {
        return false;
    }
    outFullPath = full;
    return true;
}

bool IsDllLoadedInTarget(DWORD pid, const wchar_t* dllBaseName) {
    HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hProc) return false;
    HMODULE mods[1024];
    DWORD needed = 0;
    bool found = false;
    if (EnumProcessModulesEx(hProc, mods, sizeof(mods), &needed, LIST_MODULES_ALL)) {
        std::wstring target = NormalizeLowerPath(dllBaseName);
        DWORD count = needed / sizeof(HMODULE);
        for (DWORD i = 0; i < count; ++i) {
            wchar_t modPath[MAX_PATH] = {};
            if (GetModuleFileNameExW(hProc, mods[i], modPath, MAX_PATH)) {
                std::wstring low = NormalizeLowerPath(modPath);
                if (low.find(target) != std::wstring::npos) {
                    found = true;
                    break;
                }
            }
        }
    }
    CloseHandle(hProc);
    return found;
}

int DirectInject64(HANDLE hProc, const std::wstring& dllPath) {
    void* loadLib = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryW");
    if (!loadLib) return 3;
    SIZE_T bytes = (dllPath.size() + 1) * sizeof(wchar_t);
    void* mem = VirtualAllocEx(hProc, NULL, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) return 4;
    if (!WriteProcessMemory(hProc, mem, dllPath.c_str(), bytes, NULL)) {
        VirtualFreeEx(hProc, mem, 0, MEM_RELEASE);
        return 5;
    }
    HANDLE t = CreateRemoteThread(hProc, NULL, 0, (LPTHREAD_START_ROUTINE)loadLib, mem, 0, NULL);
    if (!t) {
        VirtualFreeEx(hProc, mem, 0, MEM_RELEASE);
        return 6;
    }
    DWORD waitRes = WaitForSingleObject(t, kRemoteLoadTimeoutMs);
    DWORD exitCode = 0;
    bool ok = (waitRes == WAIT_OBJECT_0 && GetExitCodeThread(t, &exitCode) && exitCode != 0);
    CloseHandle(t);
    if (waitRes == WAIT_OBJECT_0) VirtualFreeEx(hProc, mem, 0, MEM_RELEASE);
    return ok ? 0 : (waitRes == WAIT_TIMEOUT ? 9 : 8);
}

int RunLauncher32(DWORD pid, const std::wstring& dllPath) {
    std::wstring launcher = GetOwnDir() + L"ghost_launcher_x86.exe";
    std::wstring cmd = L"\"" + launcher + L"\" " + std::to_wstring(pid) + L" \"" + dllPath + L"\"";
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(L'\0');
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(launcher.c_str(), buf.data(), NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        return 11;
    }
    DWORD waitRes = WaitForSingleObject(pi.hProcess, kLauncherTimeoutMs);
    DWORD exitCode = 1;
    bool ok = (waitRes == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &exitCode) && exitCode == 0);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return ok ? 0 : (int)exitCode;
}

std::string HandleBrokerCommand(const std::string& line) {
    if (line == "PING") {
        return "OK " + std::to_string(GetCurrentProcessId()) + "\n";
    }
    if (line.rfind("INJECT ", 0) == 0) {
        std::string rest = line.substr(7);
        size_t sp = rest.find(' ');
        if (sp == std::string::npos) return "ERR 1 invalid_args\n";
        DWORD pid = (DWORD)strtoul(rest.substr(0, sp).c_str(), NULL, 10);
        std::string dllUtf8 = rest.substr(sp + 1);
        while (!dllUtf8.empty() && (dllUtf8.back() == '\r' || dllUtf8.back() == '\n' || dllUtf8.back() == ' ')) {
            dllUtf8.pop_back();
        }
        if (pid == 0 || pid == GetCurrentProcessId()) return "ERR 7 invalid_pid\n";

        std::wstring dllPath;
        if (!IsAllowedCoreDll(Utf8ToWide(dllUtf8), dllPath)) {
            return "ERR 12 disallowed_dll\n";
        }

        EnableDebugPrivilege();
        HANDLE hLimit = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!hLimit) {
            return "ERR " + std::to_string(GetLastError()) + " open_failed\n";
        }
        if (IsSelfOrGhostBinary(hLimit)) {
            CloseHandle(hLimit);
            return "ERR 13 self_target\n";
        }
        BOOL isWow64 = FALSE;
        IsWow64Process(hLimit, &isWow64);
        CloseHandle(hLimit);

        if (ghostctl::IsDeactivated(pid)) {
            return (ghostctl::RequestStart(pid, 5000) == ghostctl::Result::Ok)
                ? "OK\n"
                : "ERR 14 reactivate_failed\n";
        }

        std::wstring desiredDll = GetOwnDir() + (isWow64 ? L"ghost_core_x86.dll" : L"ghost_core_x64.dll");
        const wchar_t* dllBase = isWow64 ? L"ghost_core_x86.dll" : L"ghost_core_x64.dll";
        if (IsDllLoadedInTarget(pid, dllBase)) {
            return "OK\n";
        }

        int rc = 1;
        if (isWow64) {
            rc = RunLauncher32(pid, desiredDll);
        } else {
            HANDLE hTarget = OpenProcess(
                PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
                FALSE, pid);
            if (!hTarget) {
                rc = (GetLastError() == ERROR_ACCESS_DENIED) ? 2 : 10;
            } else {
                rc = DirectInject64(hTarget, desiredDll);
                CloseHandle(hTarget);
            }
        }
        if (rc == 0 || IsDllLoadedInTarget(pid, dllBase)) {
            return "OK\n";
        }
        return "ERR " + std::to_string(rc) + " inject_failed\n";
    }
    return "ERR 1 unknown_cmd\n";
}

void ServePipeClient(HANDLE hPipe) {
    char buf[2048] = {};
    DWORD readBytes = 0;
    if (ReadFile(hPipe, buf, sizeof(buf) - 1, &readBytes, NULL) && readBytes > 0) {
        std::string req(buf, readBytes);
        while (!req.empty() && (req.back() == '\r' || req.back() == '\n')) req.pop_back();
        std::string resp = HandleBrokerCommand(req);
        DWORD written = 0;
        WriteFile(hPipe, resp.data(), (DWORD)resp.size(), &written, NULL);
        FlushFileBuffers(hPipe);
    }
    DisconnectNamedPipe(hPipe);
    CloseHandle(hPipe);
}

HANDLE CreateBrokerPipeInstance() {
    // Grant Authenticated Users RW so non-elevated GUI instances can request
    // privileged injection cleanly without spawning UAC prompts.
    PSECURITY_DESCRIPTOR pSd = NULL;
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, FALSE };
    const wchar_t* sddl = L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)";
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &pSd, NULL)) {
        sa.lpSecurityDescriptor = pSd;
    }
    HANDLE hPipe = CreateNamedPipeW(
        kBrokerPipeName,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
        PIPE_UNLIMITED_INSTANCES,
        4096, 4096, 0,
        pSd ? &sa : NULL);
    if (pSd) LocalFree(pSd);
    return hPipe;
}

void SetSvcState(DWORD state, DWORD exitCode = NO_ERROR, DWORD waitHint = 0) {
    g_serviceStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_serviceStatus.dwCurrentState = state;
    g_serviceStatus.dwControlsAccepted = (state == SERVICE_START_PENDING) ? 0 : (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN);
    g_serviceStatus.dwWin32ExitCode = exitCode;
    g_serviceStatus.dwWaitHint = waitHint;
    if (g_statusHandle) SetServiceStatus(g_statusHandle, &g_serviceStatus);
}

void WINAPI ServiceCtrlHandler(DWORD ctrl) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        g_stopping = true;
        SetSvcState(SERVICE_STOP_PENDING, NO_ERROR, 3000);
        if (g_stopEvent) SetEvent(g_stopEvent);
    }
}

void WINAPI ServiceMain(DWORD, LPWSTR*) {
    g_statusHandle = RegisterServiceCtrlHandlerW(kServiceName, ServiceCtrlHandler);
    if (!g_statusHandle) return;
    SetSvcState(SERVICE_START_PENDING, NO_ERROR, 3000);
    g_stopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    EnableDebugPrivilege();
    SetSvcState(SERVICE_RUNNING);

    while (!g_stopping.load()) {
        HANDLE hPipe = CreateBrokerPipeInstance();
        if (hPipe == INVALID_HANDLE_VALUE) {
            if (WaitForSingleObject(g_stopEvent, 500) == WAIT_OBJECT_0) break;
            continue;
        }
        OVERLAPPED ov = {};
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        BOOL ok = ConnectNamedPipe(hPipe, &ov);
        DWORD err = GetLastError();
        if (!ok && err == ERROR_IO_PENDING) {
            HANDLE waits[2] = { g_stopEvent, ov.hEvent };
            DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
            if (w == WAIT_OBJECT_0) {
                CancelIoEx(hPipe, &ov);
                CloseHandle(ov.hEvent);
                CloseHandle(hPipe);
                break;
            }
            DWORD dummy = 0;
            ok = GetOverlappedResult(hPipe, &ov, &dummy, FALSE);
        } else if (!ok && err == ERROR_PIPE_CONNECTED) {
            ok = TRUE;
        }
        CloseHandle(ov.hEvent);
        if (ok) {
            std::thread(ServePipeClient, hPipe).detach();
        } else {
            CloseHandle(hPipe);
        }
    }

    if (g_stopEvent) {
        CloseHandle(g_stopEvent);
        g_stopEvent = NULL;
    }
    SetSvcState(SERVICE_STOPPED);
}

int InstallOrUpdateService(const std::wstring& sourceDir) {
    std::wstring binPath = sourceDir.empty() ? GetOwnExePath() : (sourceDir + L"\\ghost_watchdog.exe");
    std::wstring cmdLine = L"\"" + binPath + L"\" --service";

    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!scm) return 2;

    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_ALL_ACCESS);
    if (!svc) {
        svc = CreateServiceW(
            scm, kServiceName, kServiceDisplay,
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            cmdLine.c_str(),
            NULL, NULL, NULL, NULL, NULL);
        if (!svc) {
            CloseServiceHandle(scm);
            return 3;
        }
    } else {
        ChangeServiceConfigW(
            svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
            cmdLine.c_str(), NULL, NULL, NULL, NULL, NULL, kServiceDisplay);
    }

    SERVICE_DESCRIPTIONW desc = {};
    wchar_t descText[] = L"Ghost Proxifier privilege broker service for UAC-free process injection.";
    desc.lpDescription = descText;
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);

    SERVICE_STATUS_PROCESS ssp = {};
    DWORD needed = 0;
    if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &needed)) {
        if (ssp.dwCurrentState != SERVICE_RUNNING) {
            StartServiceW(svc, 0, NULL);
            for (int i = 0; i < 40; ++i) {
                Sleep(150);
                if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &needed) &&
                    ssp.dwCurrentState == SERVICE_RUNNING) {
                    break;
                }
            }
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return 0;
}

int UninstallService() {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return 2;
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (!svc) {
        DWORD err = GetLastError();
        CloseServiceHandle(scm);
        return (err == ERROR_SERVICE_DOES_NOT_EXIST) ? 0 : 3;
    }
    SERVICE_STATUS ss = {};
    ControlService(svc, SERVICE_CONTROL_STOP, &ss);
    for (int i = 0; i < 30; ++i) {
        Sleep(150);
        SERVICE_STATUS_PROCESS ssp = {};
        DWORD needed = 0;
        if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &needed) ||
            ssp.dwCurrentState == SERVICE_STOPPED) {
            break;
        }
    }
    BOOL deleted = DeleteService(svc);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return deleted ? 0 : 4;
}

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return 1;

    int rc = 1;
    std::wstring mode = (argc >= 2) ? argv[1] : L"";
    if (mode == L"--service") {
        SERVICE_TABLE_ENTRYW table[] = {
            { const_cast<LPWSTR>(kServiceName), ServiceMain },
            { NULL, NULL }
        };
        rc = StartServiceCtrlDispatcherW(table) ? 0 : 1;
    } else if (mode == L"--install-service") {
        std::wstring sourceDir;
        for (int i = 2; i + 1 < argc; ++i) {
            if (wcscmp(argv[i], L"--source-dir") == 0) sourceDir = argv[i + 1];
        }
        rc = InstallOrUpdateService(sourceDir);
    } else if (mode == L"--uninstall-service") {
        rc = UninstallService();
    }

    LocalFree(argv);
    return rc;
}
