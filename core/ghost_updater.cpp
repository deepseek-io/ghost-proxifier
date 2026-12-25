#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsvc.h>
#include <shellapi.h>

#include <cwchar>
#include <string>
#include <vector>

#include "zone_util.h"

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")

namespace {

constexpr const wchar_t* kServiceName = L"GhostProxifier";

bool DirectoryExistsW(const std::wstring& path) {
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

bool FileExistsW(const std::wstring& path) {
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

void DeleteDirectoryRecursiveW(const std::wstring& dir) {
    WIN32_FIND_DATAW fd = {};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) {
        RemoveDirectoryW(dir.c_str());
        return;
    }
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        std::wstring full = dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            DeleteDirectoryRecursiveW(full);
        } else {
            SetFileAttributesW(full.c_str(), FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(full.c_str());
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    RemoveDirectoryW(dir.c_str());
}

void EnsureDirRecursiveW(const std::wstring& dir) {
    if (dir.empty() || DirectoryExistsW(dir)) return;
    size_t pos = dir.find_last_of(L"\\/");
    if (pos != std::wstring::npos && pos > 2) {
        EnsureDirRecursiveW(dir.substr(0, pos));
    }
    CreateDirectoryW(dir.c_str(), NULL);
}

bool StopServiceIfRunning(bool& outWasRunning) {
    outWasRunning = false;
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return true;
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS);
    if (!svc) {
        CloseServiceHandle(scm);
        return true;
    }
    SERVICE_STATUS_PROCESS ssp = {};
    DWORD needed = 0;
    if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &needed) &&
        ssp.dwCurrentState == SERVICE_RUNNING) {
        outWasRunning = true;
        SERVICE_STATUS ss = {};
        ControlService(svc, SERVICE_CONTROL_STOP, &ss);
        for (int i = 0; i < 40; ++i) {
            Sleep(150);
            if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &needed) &&
                ssp.dwCurrentState == SERVICE_STOPPED) {
                break;
            }
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return true;
}

void StartServiceIfNeeded(bool shouldStart) {
    if (!shouldStart) return;
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_START);
    if (svc) {
        StartServiceW(svc, 0, NULL);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

bool ExtractZipWithTar(const std::wstring& zipPath, const std::wstring& destDir) {
    EnsureDirRecursiveW(destDir);
    wchar_t sysDir[MAX_PATH] = {};
    GetSystemDirectoryW(sysDir, MAX_PATH);
    std::wstring tarExe = std::wstring(sysDir) + L"\\tar.exe";
    std::wstring cmd = L"\"" + tarExe + L"\" -xf \"" + zipPath + L"\" -C \"" + destDir + L"\"";
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(L'\0');

    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(tarExe.c_str(), buf.data(), NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        return false;
    }
    WaitForSingleObject(pi.hProcess, 60000);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return code == 0;
}

std::wstring ResolvePayloadRoot(const std::wstring& stageDir) {
    if (FileExistsW(stageDir + L"\\ghost-proxifier-gui.exe") ||
        FileExistsW(stageDir + L"\\ghost_core_x64.dll")) {
        return stageDir;
    }
    WIN32_FIND_DATAW fd = {};
    HANDLE h = FindFirstFileW((stageDir + L"\\*").c_str(), &fd);
    std::wstring singleSubdir;
    int subCount = 0;
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                singleSubdir = stageDir + L"\\" + fd.cFileName;
                subCount++;
            } else {
                subCount = 2; // mixed top-level files
                break;
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    if (subCount == 1 &&
        (FileExistsW(singleSubdir + L"\\ghost-proxifier-gui.exe") ||
         FileExistsW(singleSubdir + L"\\ghost_core_x64.dll"))) {
        return singleSubdir;
    }
    return stageDir;
}

bool CopyTreeWithRollback(
    const std::wstring& srcRoot,
    const std::wstring& dstRoot,
    const std::wstring& rollbackRoot,
    std::vector<std::wstring>& outBackedUpRelPaths,
    std::vector<std::wstring>& outAddedRelPaths,
    const std::wstring& relPrefix = L"") {
    EnsureDirRecursiveW(dstRoot);
    WIN32_FIND_DATAW fd = {};
    HANDLE h = FindFirstFileW((srcRoot + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return false;

    bool ok = true;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        std::wstring rel = relPrefix.empty() ? fd.cFileName : (relPrefix + L"\\" + fd.cFileName);
        std::wstring sFull = srcRoot + L"\\" + fd.cFileName;
        std::wstring dFull = dstRoot + L"\\" + fd.cFileName;
        std::wstring bFull = rollbackRoot + L"\\" + rel;

        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!CopyTreeWithRollback(sFull, dFull, rollbackRoot, outBackedUpRelPaths, outAddedRelPaths, rel)) {
                ok = false;
                break;
            }
        } else {
            if (relPrefix.empty() && _wcsicmp(fd.cFileName, L"config.json") == 0 && FileExistsW(dFull)) {
                continue;
            }
            if (FileExistsW(dFull)) {
                size_t slash = bFull.find_last_of(L"\\/");
                if (slash != std::wstring::npos) EnsureDirRecursiveW(bFull.substr(0, slash));
                if (MoveFileExW(dFull.c_str(), bFull.c_str(), MOVEFILE_REPLACE_EXISTING)) {
                    outBackedUpRelPaths.push_back(rel);
                } else if (!CopyFileW(dFull.c_str(), bFull.c_str(), FALSE)) {
                    ok = false;
                    break;
                } else {
                    outBackedUpRelPaths.push_back(rel);
                }
            } else {
                outAddedRelPaths.push_back(rel);
            }

            if (!CopyFileW(sFull.c_str(), dFull.c_str(), FALSE)) {
                ok = false;
                break;
            }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return ok;
}

void RollbackFiles(
    const std::wstring& dstRoot,
    const std::wstring& rollbackRoot,
    const std::vector<std::wstring>& backedUp,
    const std::vector<std::wstring>& added) {
    for (const auto& rel : added) {
        DeleteFileW((dstRoot + L"\\" + rel).c_str());
    }
    for (const auto& rel : backedUp) {
        MoveFileExW((rollbackRoot + L"\\" + rel).c_str(),
                    (dstRoot + L"\\" + rel).c_str(),
                    MOVEFILE_REPLACE_EXISTING);
    }
}

void WaitForHostExit(DWORD pid) {
    if (pid == 0) return;
    HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (!h) return;
    WaitForSingleObject(h, 30000);
    CloseHandle(h);
    Sleep(300);
}

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return 1;

    std::wstring targetDir, zipPath, relaunchExe;
    DWORD hostPid = 0;
    bool relocated = false;
    for (int i = 1; i < argc; ++i) {
        if (wcscmp(argv[i], L"--relocated") == 0) relocated = true;
        else if (wcscmp(argv[i], L"--target-dir") == 0 && i + 1 < argc) targetDir = argv[++i];
        else if (wcscmp(argv[i], L"--zip") == 0 && i + 1 < argc) zipPath = argv[++i];
        else if (wcscmp(argv[i], L"--pid") == 0 && i + 1 < argc) hostPid = wcstoul(argv[++i], NULL, 10);
        else if (wcscmp(argv[i], L"--relaunch") == 0 && i + 1 < argc) relaunchExe = argv[++i];
    }
    LocalFree(argv);

    if (!relocated || targetDir.empty() || zipPath.empty()) return 2;
    while (!targetDir.empty() && (targetDir.back() == L'\\' || targetDir.back() == L'/')) {
        targetDir.pop_back();
    }

    WaitForHostExit(hostPid);

    bool wasSvcRunning = false;
    StopServiceIfRunning(wasSvcRunning);

    wchar_t tmpRoot[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmpRoot);
    std::wstring stageDir = std::wstring(tmpRoot) + L"GhostUpdateStage_" + std::to_wstring(GetTickCount64());
    std::wstring rollbackDir = targetDir + L"\\.ghost-update-rollback";

    int rc = 1;
    if (ExtractZipWithTar(zipPath, stageDir)) {
        std::wstring payloadRoot = ResolvePayloadRoot(stageDir);
        if (FileExistsW(payloadRoot + L"\\ghost-proxifier-gui.exe") ||
            FileExistsW(payloadRoot + L"\\ghost_core_x64.dll")) {
            DeleteDirectoryRecursiveW(rollbackDir);
            std::vector<std::wstring> backedUp, added;
            if (CopyTreeWithRollback(payloadRoot, targetDir, rollbackDir, backedUp, added)) {
                DeleteDirectoryRecursiveW(rollbackDir);
                StripZoneIdentifierRecursive(targetDir);
                rc = 0;
            } else {
                RollbackFiles(targetDir, rollbackDir, backedUp, added);
                DeleteDirectoryRecursiveW(rollbackDir);
                rc = 4;
            }
        } else {
            rc = 3;
        }
    }

    DeleteDirectoryRecursiveW(stageDir);
    DeleteFileW(zipPath.c_str());

    StartServiceIfNeeded(wasSvcRunning);

    if (!relaunchExe.empty() && FileExistsW(relaunchExe)) {
        STARTUPINFOW si = { sizeof(si) };
        PROCESS_INFORMATION pi = {};
        std::wstring cmd = L"\"" + relaunchExe + L"\"";
        std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
        cmdBuf.push_back(L'\0');
        if (CreateProcessW(relaunchExe.c_str(), cmdBuf.data(), NULL, NULL, FALSE, 0, NULL, targetDir.c_str(), &si, &pi)) {
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
    }
    return rc;
}
