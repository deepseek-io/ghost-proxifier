#include "globals.h"
#include <wchar.h>
#include <objbase.h>
#include <shellapi.h>
#include <shobjidl.h>

// ============================================================================
// Process Creation Hooks (smart mode child takeover)
// ============================================================================
// In smart mode ("智能探测") a child process must be injected before its main
// thread runs. Polling from the GUI cannot guarantee that for short commands
// such as curl.exe, which may connect() before an asynchronous injection
// finishes. When g_Config.AutoTree is enabled we suspend every child created
// via CreateProcessW/A, inject this DLL synchronously, and only then resume it
// (unless the caller requested CREATE_SUSPENDED itself).
//
// Main-process-only mode (AutoTree == false) leaves this hook as a pass-through.

typedef BOOL(WINAPI* CreateProcessW_t)(
    LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
    LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation);

typedef BOOL(WINAPI* CreateProcessA_t)(
    LPCSTR lpApplicationName, LPSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
    LPCSTR lpCurrentDirectory, LPSTARTUPINFOA lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation);

typedef BOOL(WINAPI* ShellExecuteExW_t)(SHELLEXECUTEINFOW* pExecInfo);

static CreateProcessW_t real_CreateProcessW = nullptr;
static CreateProcessA_t real_CreateProcessA = nullptr;
static ShellExecuteExW_t real_ShellExecuteExW = nullptr;

// Prevents recursive interception while the injector itself launches a
// cross-architecture helper (ghost_launcher_*.exe) through CreateProcessW.
static thread_local bool t_SuppressAutoInject = false;

static std::string GetProcessBaseNameUtf8(HANDLE hProcess) {
    wchar_t path[MAX_PATH] = {};
    DWORD sz = MAX_PATH;
    if (!hProcess || !QueryFullProcessImageNameW(hProcess, 0, path, &sz) || sz == 0) {
        return "unknown";
    }
    wchar_t* base = wcsrchr(path, L'\\');
    base = base ? base + 1 : path;
    int baseLen = (int)wcslen(base);
    if (baseLen <= 0) return "unknown";
    int len = WideCharToMultiByte(CP_UTF8, 0, base, baseLen, NULL, 0, NULL, NULL);
    if (len <= 0) return "unknown";
    std::string out((size_t)len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, base, baseLen, &out[0], len, NULL, NULL);
    return out;
}

static bool ShouldAutoInjectChildren() {
    if (!g_Initialized) return false;
    std::lock_guard<std::mutex> lock(g_ConfigMutex);
    return g_Config.AutoTree;
}

// Inject into the suspended child and resume it when the caller did not ask
// for CREATE_SUSPENDED. Failures are logged but never abort the child launch.
static void InjectChildAndResume(LPPROCESS_INFORMATION pi, DWORD callerFlags) {
    if (!pi || !pi->hProcess || !pi->hThread) return;

    bool prevSuppress = t_SuppressAutoInject;
    t_SuppressAutoInject = true;
    bool injected = InjectDllW(pi->hProcess);
    t_SuppressAutoInject = prevSuppress;

    std::string childName = GetProcessBaseNameUtf8(pi->hProcess);
    if (injected) {
        NetLog("[Watch] Auto-injected child PID %lu (%s) before resume",
            pi->dwProcessId, childName.c_str());
    } else {
        NetLog("[Watch] Auto-inject failed for child PID %lu (%s); child resumed without confirmed proxy takeover",
            pi->dwProcessId, childName.c_str());
    }

    if (!(callerFlags & CREATE_SUSPENDED)) {
        ResumeThread(pi->hThread);
    }
}

static BOOL WINAPI hook_CreateProcessW(
    LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
    LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation) {
    if (!real_CreateProcessW) return FALSE;

    if (t_SuppressAutoInject || !lpProcessInformation ||
        (dwCreationFlags & (DEBUG_PROCESS | DEBUG_ONLY_THIS_PROCESS)) ||
        !ShouldAutoInjectChildren()) {
        return real_CreateProcessW(lpApplicationName, lpCommandLine,
            lpProcessAttributes, lpThreadAttributes, bInheritHandles,
            dwCreationFlags, lpEnvironment, lpCurrentDirectory,
            lpStartupInfo, lpProcessInformation);
    }

    // C-20: hand the config to this child explicitly (also when the caller
    // supplied its own environment block, which used to drop every GHOST_*).
    std::vector<wchar_t> childEnv = BuildChildEnvironmentBlock(
        lpEnvironment, (dwCreationFlags & CREATE_UNICODE_ENVIRONMENT) != 0);
    BOOL ok = real_CreateProcessW(lpApplicationName, lpCommandLine,
        lpProcessAttributes, lpThreadAttributes, bInheritHandles,
        dwCreationFlags | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
        childEnv.data(), lpCurrentDirectory,
        lpStartupInfo, lpProcessInformation);
    if (!ok) return FALSE;

    InjectChildAndResume(lpProcessInformation, dwCreationFlags);
    return TRUE;
}

static BOOL WINAPI hook_CreateProcessA(
    LPCSTR lpApplicationName, LPSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
    LPCSTR lpCurrentDirectory, LPSTARTUPINFOA lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation) {
    if (!real_CreateProcessA) return FALSE;

    if (t_SuppressAutoInject || !lpProcessInformation ||
        (dwCreationFlags & (DEBUG_PROCESS | DEBUG_ONLY_THIS_PROCESS)) ||
        !ShouldAutoInjectChildren()) {
        return real_CreateProcessA(lpApplicationName, lpCommandLine,
            lpProcessAttributes, lpThreadAttributes, bInheritHandles,
            dwCreationFlags, lpEnvironment, lpCurrentDirectory,
            lpStartupInfo, lpProcessInformation);
    }

    // CreateProcessA may forward to CreateProcessW internally; suppress the
    // W hook while creating so injection/resume happens exactly once here.
    std::vector<wchar_t> childEnv = BuildChildEnvironmentBlock(
        lpEnvironment, (dwCreationFlags & CREATE_UNICODE_ENVIRONMENT) != 0); // C-20
    bool prevSuppress = t_SuppressAutoInject;
    t_SuppressAutoInject = true;
    BOOL ok = real_CreateProcessA(lpApplicationName, lpCommandLine,
        lpProcessAttributes, lpThreadAttributes, bInheritHandles,
        dwCreationFlags | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
        childEnv.data(), lpCurrentDirectory,
        lpStartupInfo, lpProcessInformation);
    t_SuppressAutoInject = prevSuppress;
    if (!ok) return FALSE;

    InjectChildAndResume(lpProcessInformation, dwCreationFlags);
    return TRUE;
}

static bool EndsWithNoCaseW(const std::wstring& s, const wchar_t* suffix) {
    size_t slen = wcslen(suffix);
    if (s.size() < slen) return false;
    return _wcsicmp(s.c_str() + s.size() - slen, suffix) == 0;
}

static std::wstring TrimAndUnquoteW(const wchar_t* raw) {
    if (!raw) return L"";
    std::wstring s(raw);
    while (!s.empty() && (s.front() == L' ' || s.front() == L'\t')) s.erase(s.begin());
    while (!s.empty() && (s.back() == L' ' || s.back() == L'\t')) s.pop_back();
    if (s.size() >= 2 && s.front() == L'"' && s.back() == L'"') {
        s = s.substr(1, s.size() - 2);
    }
    return s;
}

static bool IsUriLikeW(const std::wstring& s) {
    size_t colon = s.find(L':');
    if (colon == std::wstring::npos || colon <= 1) return false; // allow C:\...
    size_t slash = s.find_first_of(L"\\/");
    return (slash == std::wstring::npos || colon < slash);
}

static std::string WideToUtf8Simple(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), NULL, 0, NULL, NULL);
    if (n <= 0) return "";
    std::string out((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &out[0], n, NULL, NULL);
    return out;
}

static std::wstring QuoteWinArgW(const std::wstring& arg) {
    std::wstring out = L"\"";
    size_t bsCount = 0;
    for (wchar_t ch : arg) {
        if (ch == L'\\') {
            bsCount++;
        } else if (ch == L'"') {
            out.append(bsCount * 2 + 1, L'\\');
            out.push_back(L'"');
            bsCount = 0;
        } else {
            out.append(bsCount, L'\\');
            out.push_back(ch);
            bsCount = 0;
        }
    }
    out.append(bsCount * 2, L'\\');
    out.push_back(L'"');
    return out;
}

static std::wstring GetOwnDllDirectoryW() {
    HMODULE hm = GetModuleHandleA("ghost_core_x64.dll");
    if (!hm) hm = GetModuleHandleA("ghost_core_x86.dll");
    wchar_t path[MAX_PATH] = {};
    DWORD len = hm ? GetModuleFileNameW(hm, path, MAX_PATH) : 0;
    std::wstring s(path, len);
    size_t slash = s.find_last_of(L"\\/");
    return (slash != std::wstring::npos) ? s.substr(0, slash) : L"";
}

// Resolve .lnk via dynamically loaded ole32.dll so ghost_core keeps zero static ole32 imports.
static bool ResolveLnkDynamic(const std::wstring& lnkPath, std::wstring& outExe,
                              std::wstring& outArgs, std::wstring& outDir) {
    HMODULE hOle = GetModuleHandleW(L"ole32.dll");
    if (!hOle) hOle = LoadLibraryW(L"ole32.dll");
    if (!hOle) return false;

    typedef HRESULT(WINAPI* CoInitializeEx_t)(LPVOID, DWORD);
    typedef void(WINAPI* CoUninitialize_t)(void);
    typedef HRESULT(WINAPI* CoCreateInstance_t)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID*);
    auto pCoInit = (CoInitializeEx_t)GetProcAddress(hOle, "CoInitializeEx");
    auto pCoUninit = (CoUninitialize_t)GetProcAddress(hOle, "CoUninitialize");
    auto pCoCreate = (CoCreateInstance_t)GetProcAddress(hOle, "CoCreateInstance");
    if (!pCoInit || !pCoUninit || !pCoCreate) return false;

    static const GUID kCLSID_ShellLink = { 0x00021401, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
    static const GUID kIID_IShellLinkW = { 0x000214F9, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
    static const GUID kIID_IPersistFile = { 0x0000010b, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };

    HRESULT coHr = pCoInit(NULL, COINIT_APARTMENTTHREADED);
    bool ok = false;
    IShellLinkW* psl = nullptr;
    if (SUCCEEDED(pCoCreate(kCLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, kIID_IShellLinkW, (void**)&psl)) && psl) {
        IPersistFile* ppf = nullptr;
        if (SUCCEEDED(psl->QueryInterface(kIID_IPersistFile, (void**)&ppf)) && ppf) {
            if (SUCCEEDED(ppf->Load(lnkPath.c_str(), STGM_READ))) {
                wchar_t target[MAX_PATH] = {};
                wchar_t args[1024] = {};
                wchar_t dir[MAX_PATH] = {};
                if (SUCCEEDED(psl->GetPath(target, MAX_PATH, NULL, SLGP_RAWPATH)) && target[0]) {
                    psl->GetArguments(args, 1024);
                    psl->GetWorkingDirectory(dir, MAX_PATH);
                    outExe = target;
                    outArgs = args;
                    outDir = dir;
                    ok = true;
                }
            }
            ppf->Release();
        }
        psl->Release();
    }
    if (SUCCEEDED(coHr)) pCoUninit();
    return ok;
}

static BOOL WINAPI hook_ShellExecuteExW(SHELLEXECUTEINFOW* pExecInfo) {
    if (!real_ShellExecuteExW) return FALSE;
    if (!pExecInfo || t_SuppressAutoInject || !ShouldAutoInjectChildren()) {
        return real_ShellExecuteExW(pExecInfo);
    }

    // Refuse unsupported PIDL/class masks and non-launch verbs cleanly.
    const ULONG unsupportedMask = SEE_MASK_IDLIST | SEE_MASK_CLASSNAME | SEE_MASK_CLASSKEY;
    if ((pExecInfo->fMask & unsupportedMask) || !pExecInfo->lpFile || !pExecInfo->lpFile[0]) {
        return real_ShellExecuteExW(pExecInfo);
    }
    bool isRunAs = (pExecInfo->lpVerb && _wcsicmp(pExecInfo->lpVerb, L"runas") == 0);
    bool isOpen = (!pExecInfo->lpVerb || !pExecInfo->lpVerb[0] || _wcsicmp(pExecInfo->lpVerb, L"open") == 0);
    if (!isOpen && !isRunAs) {
        return real_ShellExecuteExW(pExecInfo);
    }

    std::wstring rawFile = TrimAndUnquoteW(pExecInfo->lpFile);
    if (rawFile.empty() || IsUriLikeW(rawFile)) {
        return real_ShellExecuteExW(pExecInfo);
    }

    wchar_t expanded[MAX_PATH] = {};
    if (ExpandEnvironmentStringsW(rawFile.c_str(), expanded, MAX_PATH) > 0) {
        rawFile = expanded;
    }
    DWORD attr = GetFileAttributesW(rawFile.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) {
        wchar_t found[MAX_PATH] = {};
        if (SearchPathW(pExecInfo->lpDirectory, rawFile.c_str(), L".exe", MAX_PATH, found, NULL) > 0 ||
            SearchPathW(NULL, rawFile.c_str(), L".exe", MAX_PATH, found, NULL) > 0) {
            rawFile = found;
            attr = GetFileAttributesW(rawFile.c_str());
        }
    }
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) {
        return real_ShellExecuteExW(pExecInfo);
    }

    std::wstring target = rawFile;
    std::wstring params = pExecInfo->lpParameters ? pExecInfo->lpParameters : L"";
    std::wstring workDir = pExecInfo->lpDirectory ? pExecInfo->lpDirectory : L"";

    if (EndsWithNoCaseW(target, L".lnk")) {
        std::wstring lnkExe, lnkArgs, lnkDir;
        if (!ResolveLnkDynamic(target, lnkExe, lnkArgs, lnkDir)) {
            return real_ShellExecuteExW(pExecInfo);
        }
        target = lnkExe;
        if (!lnkArgs.empty()) params = params.empty() ? lnkArgs : (lnkArgs + L" " + params);
        if (workDir.empty() && !lnkDir.empty()) workDir = lnkDir;
    }

    bool isBatch = EndsWithNoCaseW(target, L".bat") || EndsWithNoCaseW(target, L".cmd");
    if (!EndsWithNoCaseW(target, L".exe") && !isBatch) {
        return real_ShellExecuteExW(pExecInfo);
    }

    std::wstring launchApp = target;
    std::wstring cmdLine;
    if (isBatch) {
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

    if (!isRunAs && real_CreateProcessW) {
        std::vector<wchar_t> envBlock = BuildChildEnvironmentBlock(NULL, TRUE);
        std::vector<wchar_t> cmdBuf(cmdLine.begin(), cmdLine.end());
        cmdBuf.push_back(L'\0');

        STARTUPINFOW si = { sizeof(si) };
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = (WORD)pExecInfo->nShow;
        PROCESS_INFORMATION pi = {};
        if (real_CreateProcessW(
                launchApp.c_str(), cmdBuf.data(),
                NULL, NULL, FALSE,
                CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                envBlock.data(),
                workDir.empty() ? NULL : workDir.c_str(),
                &si, &pi)) {
            InjectChildAndResume(&pi, 0);
            if (pExecInfo->fMask & SEE_MASK_WAITFORINPUTIDLE) {
                HMODULE hUser32 = GetModuleHandleW(L"user32.dll");
                if (hUser32) {
                    typedef DWORD(WINAPI* WaitForInputIdle_t)(HANDLE, DWORD);
                    auto pWaitIdle = (WaitForInputIdle_t)GetProcAddress(hUser32, "WaitForInputIdle");
                    if (pWaitIdle) pWaitIdle(pi.hProcess, 5000);
                }
            }
            if (pExecInfo->fMask & SEE_MASK_NOCLOSEPROCESS) {
                pExecInfo->hProcess = pi.hProcess;
            } else {
                CloseHandle(pi.hProcess);
            }
            CloseHandle(pi.hThread);
            pExecInfo->hInstApp = (HINSTANCE)33;
            NetLog("[ShellRelay] Rewritten ShellExecuteExW -> PID %lu (%s)",
                   pi.dwProcessId, WideToUtf8Simple(target).c_str());
            return TRUE;
        }
        if (GetLastError() != ERROR_ELEVATION_REQUIRED) {
            return real_ShellExecuteExW(pExecInfo);
        }
        isRunAs = true; // fall through to elevated relay
    }

    // Elevated launch ("runas" or ERROR_ELEVATION_REQUIRED): relay via ghost_launcher.exe
    std::wstring dllDir = GetOwnDllDirectoryW();
#ifdef _WIN64
    std::wstring launcherPath = dllDir + L"\\ghost_launcher_x64.exe";
#else
    std::wstring launcherPath = dllDir + L"\\ghost_launcher_x86.exe";
#endif
    if (dllDir.empty() || GetFileAttributesW(launcherPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        NetLog("[ShellRelay] Fallback direct runas: ghost_launcher not found for %s",
               WideToUtf8Simple(target).c_str());
        return real_ShellExecuteExW(pExecInfo);
    }

    std::wstring relayParams = L"--relay";
    if (pExecInfo->fMask & SEE_MASK_NOCLOSEPROCESS) relayParams += L" --wait";
    relayParams += L" --show " + std::to_wstring(pExecInfo->nShow);
    if (!workDir.empty()) relayParams += L" --workdir " + QuoteWinArgW(workDir);
    if (!params.empty()) relayParams += L" --params " + QuoteWinArgW(params);
    relayParams += L" " + QuoteWinArgW(target);

    SHELLEXECUTEINFOW relayInfo = *pExecInfo;
    relayInfo.lpVerb = isRunAs ? L"runas" : pExecInfo->lpVerb;
    relayInfo.lpFile = launcherPath.c_str();
    relayInfo.lpParameters = relayParams.c_str();
    relayInfo.lpDirectory = workDir.empty() ? NULL : workDir.c_str();

    bool prevSuppress = t_SuppressAutoInject;
    t_SuppressAutoInject = true;
    BOOL ok = real_ShellExecuteExW(&relayInfo);
    t_SuppressAutoInject = prevSuppress;

    pExecInfo->hInstApp = relayInfo.hInstApp;
    pExecInfo->hProcess = relayInfo.hProcess;
    if (ok) {
        NetLog("[ShellRelay] Elevated ShellExecuteExW relayed for %s", WideToUtf8Simple(target).c_str());
    } else {
        NetLog("[ShellRelay] Rewritten ShellExecuteExW failed (err=%lu) for %s",
               GetLastError(), WideToUtf8Simple(target).c_str());
    }
    return ok;
}

void InstallProcessHooks() {
    HMODULE h = GetModuleHandleA("kernel32.dll");
    if (h) {
        void* pW = (void*)GetProcAddress(h, "CreateProcessW");
        void* pA = (void*)GetProcAddress(h, "CreateProcessA");
        if (pW) {
            MH_CreateHook(pW, (void*)hook_CreateProcessW, (void**)&real_CreateProcessW);
        }
        if (pA) {
            MH_CreateHook(pA, (void*)hook_CreateProcessA, (void**)&real_CreateProcessA);
        }
    }

    HMODULE hShell = GetModuleHandleA("shell32.dll");
    if (hShell) {
        void* pSE = (void*)GetProcAddress(hShell, "ShellExecuteExW");
        if (pSE) {
            MH_CreateHook(pSE, (void*)hook_ShellExecuteExW, (void**)&real_ShellExecuteExW);
        }
    }
}
