#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <knownfolders.h>
#include <objbase.h>
#include <propsys.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cstdio>
#include <cwchar>
#include <string>
#include <vector>

#include "ghost_injector.h"

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "propsys.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "uuid.lib")

namespace {

// PKEY_AppUserModel_ID: {9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3}, pid=5
const PROPERTYKEY kPkeyAppUserModelId = {
    { 0x9F4C2855, 0x9F79, 0x4B39, { 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3 } }, 5
};

std::wstring GetOwnDirW() {
    wchar_t buf[MAX_PATH] = {};
    DWORD len = GetModuleFileNameW(NULL, buf, MAX_PATH);
    std::wstring s(buf, len);
    size_t pos = s.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? L".\\" : s.substr(0, pos + 1);
}

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), NULL, 0, NULL, NULL);
    if (n <= 0) return "";
    std::string out((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &out[0], n, NULL, NULL);
    return out;
}

std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\b') out += "\\b";
        else if (c == '\f') out += "\\f";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20) {
            char buf[8];
            snprintf(buf, sizeof(buf), "\\u%04x", (unsigned)c);
            out += buf;
        } else {
            out.push_back((char)c);
        }
    }
    return out;
}

void GrantAppContainerAccess(const std::wstring& filePath, DWORD accessMask) {
    if (GetFileAttributesW(filePath.c_str()) == INVALID_FILE_ATTRIBUTES) return;
    BYTE sidBuf[SECURITY_MAX_SID_SIZE] = {};
    DWORD sidSize = sizeof(sidBuf);
    if (!CreateWellKnownSid(WinBuiltinAnyPackageSid, NULL, sidBuf, &sidSize)) return;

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

int DiscoverAppsFolder(const std::wstring& outPath) {
    if (outPath.empty()) return 2;
    HRESULT coHr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    struct StoreItem {
        std::string name;
        std::string aumid;
    };
    std::vector<StoreItem> items;

    IShellItem* appsFolder = nullptr;
    if (SUCCEEDED(SHGetKnownFolderItem(FOLDERID_AppsFolder, KF_FLAG_DEFAULT, NULL, IID_PPV_ARGS(&appsFolder))) && appsFolder) {
        IEnumShellItems* pEnum = nullptr;
        if (SUCCEEDED(appsFolder->BindToHandler(NULL, BHID_EnumItems, IID_PPV_ARGS(&pEnum))) && pEnum) {
            IShellItem* child = nullptr;
            while (pEnum->Next(1, &child, NULL) == S_OK && child) {
                PWSTR pDisplay = nullptr;
                std::wstring dispName;
                if (SUCCEEDED(child->GetDisplayName(SIGDN_NORMALDISPLAY, &pDisplay)) && pDisplay) {
                    dispName = pDisplay;
                    CoTaskMemFree(pDisplay);
                }

                std::wstring aumid;
                IPropertyStore* props = nullptr;
                if (SUCCEEDED(child->BindToHandler(NULL, BHID_PropertyStore, IID_PPV_ARGS(&props))) && props) {
                    PROPVARIANT pv;
                    PropVariantInit(&pv);
                    if (SUCCEEDED(props->GetValue(kPkeyAppUserModelId, &pv)) && pv.vt == VT_LPWSTR && pv.pwszVal) {
                        aumid = pv.pwszVal;
                    }
                    PropVariantClear(&pv);
                    props->Release();
                }

                // Store / UWP packages carry PackageFamilyName!AppId; desktop shortcuts
                // without '!' are already collected cleanly by the Win32 scanner.
                if (!dispName.empty() && aumid.find(L'!') != std::wstring::npos &&
                    aumid.find(L'\\') == std::wstring::npos) {
                    items.push_back({ WideToUtf8(dispName), WideToUtf8(aumid) });
                }
                child->Release();
            }
            pEnum->Release();
        }
        appsFolder->Release();
    }

    if (SUCCEEDED(coHr)) CoUninitialize();

    FILE* fp = nullptr;
    if (_wfopen_s(&fp, outPath.c_str(), L"wb") != 0 || !fp) return 3;
    std::string json = "[";
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) json.push_back(',');
        json += "{\"name\":\"" + JsonEscape(items[i].name) + "\",\"aumid\":\"" + JsonEscape(items[i].aumid) + "\"}";
    }
    json += "]";
    fwrite(json.data(), 1, json.size(), fp);
    fclose(fp);
    return 0;
}

int LaunchAndInjectUwp(const std::wstring& aumid, const std::wstring& args, const std::wstring& pidOutPath) {
    if (aumid.empty()) return 2;

    std::wstring dir = GetOwnDirW();
    std::wstring x64Dll = dir + L"ghost_core_x64.dll";
    std::wstring x86Dll = dir + L"ghost_core_x86.dll";
    std::wstring iniPath = dir + L"ghost_config.ini";
    GrantAppContainerAccess(x64Dll, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE);
    GrantAppContainerAccess(x86Dll, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE);
    GrantAppContainerAccess(iniPath, FILE_GENERIC_READ);

    HRESULT coHr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IApplicationActivationManager* pAam = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_ApplicationActivationManager, NULL, CLSCTX_LOCAL_SERVER,
                                  IID_PPV_ARGS(&pAam));
    if (FAILED(hr) || !pAam) {
        if (SUCCEEDED(coHr)) CoUninitialize();
        return 4;
    }

    DWORD pid = 0;
    hr = pAam->ActivateApplication(aumid.c_str(), args.empty() ? NULL : args.c_str(), AO_NONE, &pid);
    pAam->Release();
    if (SUCCEEDED(coHr)) CoUninitialize();

    if (FAILED(hr) || pid == 0) {
        return 5;
    }

    if (!pidOutPath.empty()) {
        FILE* fp = nullptr;
        if (_wfopen_s(&fp, pidOutPath.c_str(), L"wb") == 0 && fp) {
            fprintf(fp, "%lu", (unsigned long)pid);
            fclose(fp);
        }
    }

    bool target64 = true;
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hProc) {
        BOOL wow64 = FALSE;
        if (IsWow64Process(hProc, &wow64)) target64 = !wow64;
        CloseHandle(hProc);
    }

    std::wstring dllPath = target64 ? x64Dll : x86Dll;
    return InjectDllExW(pid, dllPath.c_str(), true) ? 0 : 6;
}

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return 1;

    int rc = 1;
    std::wstring mode = (argc >= 2) ? argv[1] : L"";
    if (mode == L"--discover") {
        std::wstring outPath;
        for (int i = 2; i + 1 < argc; ++i) {
            if (wcscmp(argv[i], L"--out") == 0) outPath = argv[i + 1];
        }
        rc = DiscoverAppsFolder(outPath);
    } else if (mode == L"--launch" && argc >= 3) {
        std::wstring aumid = argv[2];
        std::wstring args;
        std::wstring pidOut;
        for (int i = 3; i + 1 < argc; ++i) {
            if (wcscmp(argv[i], L"--args") == 0) args = argv[++i];
            else if (wcscmp(argv[i], L"--pid-out") == 0) pidOut = argv[++i];
        }
        rc = LaunchAndInjectUwp(aumid, args, pidOut);
    }

    LocalFree(argv);
    return rc;
}
