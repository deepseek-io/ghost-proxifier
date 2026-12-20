#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <shellapi.h>
#include <algorithm>
#include <string>
#include <vector>

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "shell32.lib")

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
static bool WaitLauncherSucceeded(HANDLE hProcess) {
    if (WaitForSingleObject(hProcess, kLauncherTimeoutMs) != WAIT_OBJECT_0) return false;
    DWORD exitCode = 1;
    return GetExitCodeProcess(hProcess, &exitCode) && exitCode == 0;
}

static bool RunLauncherInjector(DWORD pid, const wchar_t* dllPath, bool targetIsWow64, bool elevated) {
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
            return false;
        }

        bool ok = WaitLauncherSucceeded(sei.hProcess);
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

    bool ok = WaitLauncherSucceeded(pi.hProcess);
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

static bool DirectInjectDllW(DWORD pid, const wchar_t* dllPath) {
    EnableDebugPrivilege();
    HANDLE h = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
        FALSE, pid);
    if (!h) return false;

    // C-18: LoadLibraryW + UTF-16 path (no lossy CP_ACP conversion).
    void* loadLibraryAddr = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryW");
    if (!loadLibraryAddr) {
        CloseHandle(h);
        return false;
    }

    SIZE_T pathBytes = (wcslen(dllPath) + 1) * sizeof(wchar_t);
    void* m = VirtualAllocEx(h, NULL, pathBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!m) {
        CloseHandle(h);
        return false;
    }

    if (!WriteProcessMemory(h, m, dllPath, pathBytes, NULL)) {
        VirtualFreeEx(h, m, 0, MEM_RELEASE);
        CloseHandle(h);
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
        return ok;
    }

    VirtualFreeEx(h, m, 0, MEM_RELEASE);
    CloseHandle(h);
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

GHOST_API bool InjectDllW(DWORD pid, const wchar_t* dllPath) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h) return false;

    // Safety check: Don't inject into Ghost's own processes
    wchar_t processPath[MAX_PATH] = { 0 };
    if (GetModuleFileNameExW(h, NULL, processPath, MAX_PATH)) {
        std::wstring wsPath = processPath;
        std::transform(wsPath.begin(), wsPath.end(), wsPath.begin(), ::tolower);
        if (wsPath.find(L"ghost-proxifier.exe") != std::wstring::npos) {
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
        return ghostctl::RequestStart(pid, 5000) == ghostctl::Result::Ok;
    }

    if (isWow64) {
        if (RunLauncherInjector(pid, dllPath, true, false) || loaded()) return true;
        return RunLauncherInjector(pid, dllPath, true, true) || loaded();
    }

    if (DirectInjectDllW(pid, dllPath) || loaded()) return true;
    if (RunLauncherInjector(pid, dllPath, false, false) || loaded()) return true;
    return RunLauncherInjector(pid, dllPath, false, true) || loaded();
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
