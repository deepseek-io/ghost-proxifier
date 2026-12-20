#include "globals.h"
#include <wchar.h>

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

static CreateProcessW_t real_CreateProcessW = nullptr;
static CreateProcessA_t real_CreateProcessA = nullptr;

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

void InstallProcessHooks() {
    HMODULE h = GetModuleHandleA("kernel32.dll");
    if (!h) return;

    void* pW = (void*)GetProcAddress(h, "CreateProcessW");
    void* pA = (void*)GetProcAddress(h, "CreateProcessA");
    if (pW) {
        MH_CreateHook(pW, (void*)hook_CreateProcessW, (void**)&real_CreateProcessW);
    }
    if (pA) {
        MH_CreateHook(pA, (void*)hook_CreateProcessA, (void**)&real_CreateProcessA);
    }
}
