#pragma once
// C-06: control channel between an injected ghost_core DLL and the CLI/GUI.
//
// Unloading a hooking DLL with a remote FreeLibrary is unsafe: other threads
// may be executing inside hook functions (e.g. blocked in recv) or inside
// Ghost's worker threads, and their code would disappear underneath them.
// Instead "eject" deactivates Ghost in place: all hooks are disabled, stats
// reporting stops, and the DLL stays pinned in memory. "Inject" on a process
// with a deactivated Ghost re-reads the config and re-enables the hooks.
//
// Named events (session-local, one set per target PID), all created by the DLL:
//   Stop     auto-reset    set by the ejector    -> DLL deactivates
//   Start    auto-reset    set by the injector   -> DLL re-activates
//   Inactive manual-reset  set by the DLL while deactivated (also the ack)
#include <windows.h>
#include <stdio.h>

namespace ghostctl {

enum class Kind { Stop, Start, Inactive };

inline void EventName(Kind kind, DWORD pid, wchar_t* out, size_t cch) {
    const wchar_t* tag = kind == Kind::Stop ? L"Stop" : kind == Kind::Start ? L"Start" : L"Inactive";
    swprintf_s(out, cch, L"Local\\GhostCtl_%s_%lu", tag, (unsigned long)pid);
}

inline HANDLE OpenCtlEvent(Kind kind, DWORD pid, DWORD access) {
    wchar_t name[64];
    EventName(kind, pid, name, 64);
    return OpenEventW(access, FALSE, name);
}

// True when the DLL in `pid` exists and reports itself deactivated.
inline bool IsDeactivated(DWORD pid) {
    HANDLE h = OpenCtlEvent(Kind::Inactive, pid, SYNCHRONIZE);
    if (!h) return false;
    bool inactive = WaitForSingleObject(h, 0) == WAIT_OBJECT_0;
    CloseHandle(h);
    return inactive;
}

enum class Result { Ok, NoChannel, Timeout };

// Ask the DLL in `pid` to deactivate and wait for its acknowledgement.
inline Result RequestStop(DWORD pid, DWORD timeoutMs) {
    HANDLE stop = OpenCtlEvent(Kind::Stop, pid, EVENT_MODIFY_STATE);
    HANDLE inactive = OpenCtlEvent(Kind::Inactive, pid, SYNCHRONIZE);
    if (!stop || !inactive) {
        if (stop) CloseHandle(stop);
        if (inactive) CloseHandle(inactive);
        return Result::NoChannel;
    }
    SetEvent(stop);
    DWORD w = WaitForSingleObject(inactive, timeoutMs);
    CloseHandle(stop);
    CloseHandle(inactive);
    return w == WAIT_OBJECT_0 ? Result::Ok : Result::Timeout;
}

// Ask a deactivated DLL in `pid` to re-activate and wait until it has.
inline Result RequestStart(DWORD pid, DWORD timeoutMs) {
    HANDLE start = OpenCtlEvent(Kind::Start, pid, EVENT_MODIFY_STATE);
    HANDLE inactive = OpenCtlEvent(Kind::Inactive, pid, SYNCHRONIZE);
    if (!start || !inactive) {
        if (start) CloseHandle(start);
        if (inactive) CloseHandle(inactive);
        return Result::NoChannel;
    }
    SetEvent(start);
    // The DLL resets Inactive once the hooks are enabled again.
    DWORD begin = GetTickCount();
    Result r = Result::Timeout;
    for (;;) {
        if (WaitForSingleObject(inactive, 0) != WAIT_OBJECT_0) { r = Result::Ok; break; }
        if (GetTickCount() - begin >= timeoutMs) break;
        Sleep(50);
    }
    CloseHandle(start);
    CloseHandle(inactive);
    return r;
}

} // namespace ghostctl
