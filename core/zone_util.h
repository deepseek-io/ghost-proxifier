#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <cwchar>
#include <string>

// Remove the Mark-of-the-Web (:Zone.Identifier) NTFS alternate data stream from
// files in the application directory so ShellExecuteExW("runas") does not trigger
// repeated "Open File - Security Warning" dialogs for unsigned helper binaries.
inline void StripZoneIdentifierRecursive(const std::wstring& dir) {
    if (dir.empty()) return;
    WIN32_FIND_DATAW fd = {};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        std::wstring full = dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            StripZoneIdentifierRecursive(full);
        } else {
            std::wstring ads = full + L":Zone.Identifier";
            if (GetFileAttributesW(ads.c_str()) != INVALID_FILE_ATTRIBUTES) {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) {
                    SetFileAttributesW(full.c_str(), fd.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY);
                }
                DeleteFileW(ads.c_str());
            }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}
