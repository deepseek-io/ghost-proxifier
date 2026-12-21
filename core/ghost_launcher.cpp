#include <windows.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <string>
#include <vector>

// Enable SeDebugPrivilege to bypass DACL deny entries on protected processes
// (AppContainer, process mitigations, etc.). No-op if not running as admin.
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

static bool IsCurrentProcess64Bit() {
#ifdef _WIN64
    return true;
#else
    BOOL wow64 = FALSE;
    return IsWow64Process(GetCurrentProcess(), &wow64) && wow64;
#endif
}

static bool IsHandle64Bit(HANDLE hProcess) {
    BOOL isWow64 = FALSE;
    if (!IsWow64Process(hProcess, &isWow64)) {
        return IsCurrentProcess64Bit();
    }
#ifdef _WIN64
    return !isWow64;
#else
    return !isWow64 && IsCurrentProcess64Bit();
#endif
}

static std::wstring GetExeDirW() {
    wchar_t buf[MAX_PATH] = {};
    DWORD len = GetModuleFileNameW(NULL, buf, MAX_PATH);
    std::wstring s(buf, len);
    size_t slash = s.find_last_of(L"\\/");
    return (slash != std::wstring::npos) ? s.substr(0, slash + 1) : L".\\";
}

static bool EndsWithNoCase(const std::wstring& s, const wchar_t* suffix) {
    size_t slen = wcslen(suffix);
    if (s.size() < slen) return false;
    return _wcsicmp(s.c_str() + s.size() - slen, suffix) == 0;
}

static int InjectPidSameArch(HANDLE h, const wchar_t* dllPath) {
    // C-18: LoadLibraryW with the UTF-16 path. The ANSI round-trip broke any
    // install path containing characters outside the system code page.
    void* loadLibraryAddr = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryW");
    if (!loadLibraryAddr) return 3;

    SIZE_T pathBytes = (wcslen(dllPath) + 1) * sizeof(wchar_t);
    void* m = VirtualAllocEx(h, NULL, pathBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!m) return 4;

    if (!WriteProcessMemory(h, m, dllPath, pathBytes, NULL)) {
        VirtualFreeEx(h, m, 0, MEM_RELEASE);
        return 5;
    }

    HANDLE t = CreateRemoteThread(h, NULL, 0, (LPTHREAD_START_ROUTINE)loadLibraryAddr, m, 0, NULL);
    if (t) {
        // C-13: keep in sync with the callers' launcher wait (15 s), which
        // must stay longer than this.
        DWORD waitResult = WaitForSingleObject(t, 10000);
        DWORD loadResult = 0;
        bool ok = waitResult == WAIT_OBJECT_0 &&
                  GetExitCodeThread(t, &loadResult) &&
                  loadResult != 0;
        CloseHandle(t);
        // Still running: the remote LoadLibraryW may yet read the path, so the
        // buffer is deliberately leaked instead of freed under its feet.
        if (waitResult == WAIT_OBJECT_0) VirtualFreeEx(h, m, 0, MEM_RELEASE);
        return ok ? 0 : (waitResult == WAIT_TIMEOUT ? 9 : 8);
    }

    VirtualFreeEx(h, m, 0, MEM_RELEASE);
    return 6;
}

static bool InjectTargetPid(DWORD pid, const wchar_t* dllPath, int& outCode) {
    HANDLE h = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
        FALSE, pid);
    if (!h) {
        DWORD err = GetLastError();
        outCode = (err == ERROR_ACCESS_DENIED) ? 2 : 10;
        return false;
    }
    outCode = InjectPidSameArch(h, dllPath);
    CloseHandle(h);
    return outCode == 0;
}

static bool ResolveShortcutW(const std::wstring& lnkPath, std::wstring& outTarget,
                             std::wstring& outArgs, std::wstring& outWorkDir) {
    HRESULT coHr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    bool ok = false;
    IShellLinkW* psl = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER,
                                 IID_IShellLinkW, (void**)&psl)) && psl) {
        IPersistFile* ppf = nullptr;
        if (SUCCEEDED(psl->QueryInterface(IID_IPersistFile, (void**)&ppf)) && ppf) {
            if (SUCCEEDED(ppf->Load(lnkPath.c_str(), STGM_READ))) {
                wchar_t target[MAX_PATH] = {};
                wchar_t args[1024] = {};
                wchar_t dir[MAX_PATH] = {};
                if (SUCCEEDED(psl->GetPath(target, MAX_PATH, NULL, SLGP_RAWPATH)) && target[0]) {
                    psl->GetArguments(args, 1024);
                    psl->GetWorkingDirectory(dir, MAX_PATH);
                    outTarget = target;
                    outArgs = args;
                    outWorkDir = dir;
                    ok = true;
                }
            }
            ppf->Release();
        }
        psl->Release();
    }
    if (SUCCEEDED(coHr)) CoUninitialize();
    return ok;
}

static int HandleRelayMode(int argc, wchar_t* argv[]) {
    bool waitChild = false;
    int nShow = SW_SHOWNORMAL;
    std::wstring workDir;
    std::wstring params;
    std::wstring target;

    for (int i = 2; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--wait") {
            waitChild = true;
        } else if (a == L"--show" && i + 1 < argc) {
            nShow = _wtoi(argv[++i]);
        } else if (a == L"--workdir" && i + 1 < argc) {
            workDir = argv[++i];
        } else if (a == L"--params" && i + 1 < argc) {
            params = argv[++i];
        } else if (target.empty()) {
            target = a;
        }
    }
    if (target.empty()) return 11;

    if (EndsWithNoCase(target, L".lnk")) {
        std::wstring resolvedExe, lnkArgs, lnkDir;
        if (!ResolveShortcutW(target, resolvedExe, lnkArgs, lnkDir)) return 12;
        target = resolvedExe;
        if (!lnkArgs.empty()) {
            params = params.empty() ? lnkArgs : (lnkArgs + L" " + params);
        }
        if (workDir.empty() && !lnkDir.empty()) {
            workDir = lnkDir;
        }
    }

    std::wstring launchApp = target;
    std::wstring cmdLine;
    if (EndsWithNoCase(target, L".bat") || EndsWithNoCase(target, L".cmd")) {
        wchar_t sysDir[MAX_PATH] = {};
        GetSystemDirectoryW(sysDir, MAX_PATH);
        launchApp = std::wstring(sysDir) + L"\\cmd.exe";
        cmdLine = L"\"" + launchApp + L"\" /c \"\"" + target + L"\"";
        if (!params.empty()) cmdLine += L" " + params;
        cmdLine += L"\"";
    } else {
        cmdLine = L"\"" + launchApp + L"\"";
        if (!params.empty()) cmdLine += L" " + params;
    }

    if (workDir.empty()) {
        size_t slash = target.find_last_of(L"\\/");
        if (slash != std::wstring::npos) workDir = target.substr(0, slash);
    }

    std::vector<wchar_t> cmdBuf(cmdLine.begin(), cmdLine.end());
    cmdBuf.push_back(L'\0');

    STARTUPINFOW si = { sizeof(si) };
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = (WORD)nShow;
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(
            launchApp.c_str(),
            cmdBuf.data(),
            NULL, NULL, FALSE,
            CREATE_SUSPENDED,
            NULL,
            workDir.empty() ? NULL : workDir.c_str(),
            &si, &pi)) {
        return 13;
    }

    bool child64 = IsHandle64Bit(pi.hProcess);
    bool self64 = (sizeof(void*) == 8);
    std::wstring exeDir = GetExeDirW();
    std::wstring dllPath = exeDir + (child64 ? L"ghost_core_x64.dll" : L"ghost_core_x86.dll");

    int injectCode = 1;
    bool injected = false;
    if (child64 == self64) {
        injectCode = InjectPidSameArch(pi.hProcess, dllPath.c_str());
        injected = (injectCode == 0);
    } else {
        std::wstring helper = exeDir + (child64 ? L"ghost_launcher_x64.exe" : L"ghost_launcher_x86.exe");
        std::wstring helperCmd = L"\"" + helper + L"\" " + std::to_wstring(pi.dwProcessId) + L" \"" + dllPath + L"\"";
        std::vector<wchar_t> hBuf(helperCmd.begin(), helperCmd.end());
        hBuf.push_back(L'\0');
        STARTUPINFOW hsi = { sizeof(hsi) };
        PROCESS_INFORMATION hpi = {};
        if (CreateProcessW(helper.c_str(), hBuf.data(), NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &hsi, &hpi)) {
            if (WaitForSingleObject(hpi.hProcess, 15000) == WAIT_OBJECT_0) {
                DWORD code = 1;
                if (GetExitCodeProcess(hpi.hProcess, &code) && code == 0) injected = true;
            }
            CloseHandle(hpi.hProcess);
            CloseHandle(hpi.hThread);
        }
    }

    if (!injected) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 14;
    }

    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);

    DWORD childExit = 0;
    if (waitChild) {
        WaitForSingleObject(pi.hProcess, INFINITE);
        GetExitCodeProcess(pi.hProcess, &childExit);
    }
    CloseHandle(pi.hProcess);
    return (int)childExit;
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return 1;

    // Enable SeDebugPrivilege before opening target — required for
    // processes with AppContainer isolation or process mitigations
    // (e.g. MS Edge renderer/utility processes).
    EnableDebugPrivilege();

    int rc = 1;
    if (argc >= 3 && wcscmp(argv[1], L"--relay") == 0) {
        rc = HandleRelayMode(argc, argv);
    } else if (argc >= 3) {
        DWORD pid = wcstoul(argv[1], NULL, 10);
        const wchar_t* dllPath = argv[2];
        if (pid == 0) {
            rc = 7;
        } else {
            InjectTargetPid(pid, dllPath, rc);
        }
    }

    LocalFree(argv);
    return rc;
}
