#include <windows.h>
#include <string>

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

// Simple 32-bit injector helper
int wmain(int argc, wchar_t* argv[]) {
    if (argc < 3) return 1;

    // Use wcstoul for wide strings
    DWORD pid = wcstoul(argv[1], NULL, 10);
    const wchar_t* dllPath = argv[2];

    if (pid == 0) return 7;

    // Enable SeDebugPrivilege before opening target — required for
    // processes with AppContainer isolation or process mitigations
    // (e.g. MS Edge renderer/utility processes).
    EnableDebugPrivilege();

    HANDLE h = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
        FALSE, pid);
    if (!h) {
        DWORD err = GetLastError();
        return (err == ERROR_ACCESS_DENIED) ? 2 : 10;
    }

    // C-18: LoadLibraryW with the UTF-16 path. The ANSI round-trip broke any
    // install path containing characters outside the system code page.
    void* loadLibraryAddr = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryW");
    if (!loadLibraryAddr) {
        CloseHandle(h);
        return 3;
    }

    SIZE_T pathBytes = (wcslen(dllPath) + 1) * sizeof(wchar_t);
    void* m = VirtualAllocEx(h, NULL, pathBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!m) {
        CloseHandle(h);
        return 4;
    }

    if (!WriteProcessMemory(h, m, dllPath, pathBytes, NULL)) {
        VirtualFreeEx(h, m, 0, MEM_RELEASE);
        CloseHandle(h);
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
        CloseHandle(h);
        return ok ? 0 : (waitResult == WAIT_TIMEOUT ? 9 : 8);
    }

    VirtualFreeEx(h, m, 0, MEM_RELEASE);
    CloseHandle(h);
    return 6;
}
