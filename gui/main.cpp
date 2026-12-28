#include <windows.h>
#include <shellapi.h>
#include <objbase.h>
#include <gdiplus.h>
#include <dwmapi.h>

#include <cwchar>
#include <memory>
#include <vector>

#include "backend.h"
#include "webview_host.h"
#include "process_manager.h"
#include "zone_util.h"

#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")

namespace {

constexpr UINT WM_APP_TRAY = WM_APP + 102;
constexpr UINT ID_TRAY_SHOW = 1001;
constexpr UINT ID_TRAY_EXIT = 1002;
constexpr int IDI_APP_ICON = 101;

struct AppContext {
    std::unique_ptr<Backend> backend;
    std::unique_ptr<WebViewHost> webview;
    NOTIFYICONDATAW nid = {};
    bool trayAdded = false;
    bool reallyQuit = false;
};

void EnableDpiAwareness() {
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32) {
        using SetDpiCtxFn = BOOL(WINAPI*)(DPI_AWARENESS_CONTEXT);
        auto fn = (SetDpiCtxFn)GetProcAddress(user32, "SetProcessDpiAwarenessContext");
        if (fn) {
            fn(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
            return;
        }
    }
    SetProcessDPIAware();
}

UINT GetEffectiveDpi(HWND hwnd) {
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32) {
        if (hwnd) {
            using GetDpiForWindowFn = UINT(WINAPI*)(HWND);
            auto fn = (GetDpiForWindowFn)GetProcAddress(user32, "GetDpiForWindow");
            if (fn) {
                UINT dpi = fn(hwnd);
                if (dpi > 0) return dpi;
            }
        }
        using GetDpiForSystemFn = UINT(WINAPI*)();
        auto sysFn = (GetDpiForSystemFn)GetProcAddress(user32, "GetDpiForSystem");
        if (sysFn) {
            UINT dpi = sysFn();
            if (dpi > 0) return dpi;
        }
    }
    HDC hdc = GetDC(NULL);
    UINT dpi = hdc ? (UINT)GetDeviceCaps(hdc, LOGPIXELSX) : 96;
    if (hdc) ReleaseDC(NULL, hdc);
    return dpi > 0 ? dpi : 96;
}

void ApplyTitleBarTheme(HWND hwnd) {
    // Match the light #F5F5FA / #FFFFFF UI palette on Windows 11
    COLORREF captionColor = RGB(245, 245, 250);
    DwmSetWindowAttribute(hwnd, 35 /*DWMWA_CAPTION_COLOR*/, &captionColor, sizeof(captionColor));
}

void AddTrayIcon(HWND hwnd, AppContext* ctx) {
    ctx->nid.cbSize = sizeof(NOTIFYICONDATAW);
    ctx->nid.hWnd = hwnd;
    ctx->nid.uID = 1;
    ctx->nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    ctx->nid.uCallbackMessage = WM_APP_TRAY;
    ctx->nid.hIcon = (HICON)LoadImageW(
        GetModuleHandleW(NULL),
        MAKEINTRESOURCEW(IDI_APP_ICON),
        IMAGE_ICON,
        GetSystemMetrics(SM_CXSMICON),
        GetSystemMetrics(SM_CYSMICON),
        LR_DEFAULTCOLOR);
    if (!ctx->nid.hIcon) {
        ctx->nid.hIcon = LoadIconW(NULL, IDI_APPLICATION);
    }
    wcscpy_s(ctx->nid.szTip, L"Ghost Proxifier");
    ctx->trayAdded = Shell_NotifyIconW(NIM_ADD, &ctx->nid) != FALSE;
}

void RemoveTrayIcon(AppContext* ctx) {
    if (ctx->trayAdded) {
        Shell_NotifyIconW(NIM_DELETE, &ctx->nid);
        ctx->trayAdded = false;
    }
    if (ctx->nid.hIcon) {
        DestroyIcon(ctx->nid.hIcon);
        ctx->nid.hIcon = NULL;
    }
}

void RestoreWindow(HWND hwnd) {
    ShowWindow(hwnd, SW_SHOW);
    if (IsIconic(hwnd)) {
        ShowWindow(hwnd, SW_RESTORE);
    }
    SetForegroundWindow(hwnd);
}

void ShowTrayMenu(HWND hwnd) {
    POINT pt = {};
    GetCursorPos(&pt);
    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    AppendMenuW(menu, MF_STRING, ID_TRAY_SHOW, L"打开 Ghost Proxifier");
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(menu, MF_STRING, ID_TRAY_EXIT, L"退出程序");

    SetForegroundWindow(hwnd);
    TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, NULL);
    DestroyMenu(menu);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* ctx = (AppContext*)GetWindowLongPtrW(hwnd, GWLP_USERDATA);

    switch (msg) {
    case WM_SIZE:
        if (ctx && ctx->webview) {
            if (wParam == SIZE_MINIMIZED) {
                ctx->webview->SetVisible(false);
            } else {
                ctx->webview->Resize(LOWORD(lParam), HIWORD(lParam));
                if (IsWindowVisible(hwnd)) {
                    ctx->webview->SetVisible(true);
                }
            }
        }
        return 0;

    case WM_WINDOWPOSCHANGED:
        if (ctx && ctx->webview) {
            const auto* wp = (const WINDOWPOS*)lParam;
            const bool visible = (IsWindowVisible(hwnd) != FALSE) && (IsIconic(hwnd) == FALSE);
            ctx->webview->SetVisible(visible);
            if (visible && wp && !(wp->flags & SWP_NOMOVE)) {
                ctx->webview->NotifyWindowPositionChanged();
            }
        }
        break;

    case WM_GETMINMAXINFO: {
        auto* mmi = (MINMAXINFO*)lParam;
        UINT dpi = GetEffectiveDpi(hwnd);
        mmi->ptMinTrackSize.x = MulDiv(920, (int)dpi, 96);
        mmi->ptMinTrackSize.y = MulDiv(620, (int)dpi, 96);
        return 0;
    }

    case WM_DPICHANGED: {
        const RECT* suggested = (const RECT*)lParam;
        if (suggested) {
            SetWindowPos(
                hwnd, NULL,
                suggested->left, suggested->top,
                suggested->right - suggested->left,
                suggested->bottom - suggested->top,
                SWP_NOZORDER | SWP_NOACTIVATE);
        }
        return 0;
    }

    case WM_APP_WEBVIEW_DISPATCH:
        if (ctx && ctx->webview) {
            ctx->webview->ProcessDispatchQueue();
        }
        return 0;

    case WM_APP_FORCE_EXIT:
        if (ctx) ctx->reallyQuit = true;
        DestroyWindow(hwnd);
        return 0;

    case WM_DROPFILES:
        if (ctx && ctx->webview) {
            HDROP hDrop = (HDROP)wParam;
            UINT count = DragQueryFileW(hDrop, 0xFFFFFFFF, NULL, 0);
            std::vector<std::wstring> paths;
            for (UINT i = 0; i < count; ++i) {
                wchar_t buf[MAX_PATH] = {};
                if (DragQueryFileW(hDrop, i, buf, MAX_PATH) > 0) {
                    paths.emplace_back(buf);
                }
            }
            DragFinish(hDrop);
            ctx->webview->NotifyDroppedFiles(paths);
        }
        return 0;

    case WM_APP_TRAY:
        if (lParam == WM_LBUTTONUP || lParam == WM_LBUTTONDBLCLK) {
            RestoreWindow(hwnd);
        } else if (lParam == WM_RBUTTONUP) {
            ShowTrayMenu(hwnd);
        }
        return 0;

    case WM_COMMAND:
        switch (LOWORD(wParam)) {
        case ID_TRAY_SHOW:
            RestoreWindow(hwnd);
            return 0;
        case ID_TRAY_EXIT:
            if (ctx) ctx->reallyQuit = true;
            DestroyWindow(hwnd);
            return 0;
        }
        break;

    case WM_CLOSE:
        if (ctx && !ctx->reallyQuit && ctx->backend && ctx->backend->MinimizeToTray()) {
            ShowWindow(hwnd, SW_HIDE);
            return 0;
        }
        DestroyWindow(hwnd);
        return 0;

    case WM_DESTROY:
        if (ctx) {
            RemoveTrayIcon(ctx);
            if (ctx->backend) ctx->backend->Stop();
        }
        PostQuitMessage(0);
        return 0;
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int nCmdShow) {
    bool startAutostart = false;
    bool startMinimized = false;
    {
        int argc = 0;
        wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
        if (argv) {
            for (int i = 1; i < argc; ++i) {
                if (_wcsicmp(argv[i], L"--autostart") == 0) startAutostart = true;
                else if (_wcsicmp(argv[i], L"--minimized") == 0) startMinimized = true;
            }
            LocalFree(argv);
        }
    }

    EnableDpiAwareness();
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    Gdiplus::GdiplusStartupInput gdiplusInput;
    ULONG_PTR gdiplusToken = 0;
    Gdiplus::GdiplusStartup(&gdiplusToken, &gdiplusInput, NULL);

    HANDLE hMutex = CreateMutexW(NULL, TRUE, L"Local\\GhostProxifierGUI_SingleInstance");
    if (hMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND existing = FindWindowW(L"GhostProxifierMainWindow", NULL);
        if (existing) {
            RestoreWindow(existing);
        }
        CloseHandle(hMutex);
        Gdiplus::GdiplusShutdown(gdiplusToken);
        CoUninitialize();
        return 0;
    }

    {
        wchar_t exePath[MAX_PATH] = {};
        if (GetModuleFileNameW(NULL, exePath, MAX_PATH) > 0) {
            std::wstring dir(exePath);
            size_t sep = dir.find_last_of(L"\\/");
            if (sep != std::wstring::npos) {
                StripZoneIdentifierRecursive(dir.substr(0, sep));
            }
        }
    }

    WNDCLASSEXW wc = { sizeof(wc) };
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = CreateSolidBrush(RGB(245, 245, 250));
    wc.lpszClassName = L"GhostProxifierMainWindow";
    wc.hIcon = LoadIconW(hInstance, MAKEINTRESOURCEW(IDI_APP_ICON));
    wc.hIconSm = wc.hIcon;
    RegisterClassExW(&wc);

    UINT dpi = GetEffectiveDpi(NULL);
    RECT workArea = { 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN) };
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &workArea, 0);

    int workW = workArea.right - workArea.left;
    int workH = workArea.bottom - workArea.top;
    int width = MulDiv(1260, (int)dpi, 96);
    int height = MulDiv(800, (int)dpi, 96);
    if (width > workW - 32) width = workW - 32;
    if (height > workH - 32) height = workH - 32;

    int posX = workArea.left + (workW - width) / 2;
    int posY = workArea.top + (workH - height) / 2;

    HWND hwnd = CreateWindowExW(
        0,
        wc.lpszClassName,
        L"Ghost Proxifier",
        WS_OVERLAPPEDWINDOW,
        posX, posY, width, height,
        NULL, NULL, hInstance, NULL);

    if (!hwnd) {
        if (hMutex) CloseHandle(hMutex);
        Gdiplus::GdiplusShutdown(gdiplusToken);
        CoUninitialize();
        return 1;
    }

    ApplyTitleBarTheme(hwnd);
    DragAcceptFiles(hwnd, TRUE);

    AppContext ctx;
    ctx.backend = std::make_unique<Backend>();
    ctx.backend->SetMainHwnd(hwnd);
    ctx.webview = std::make_unique<WebViewHost>(hwnd, ctx.backend.get());

    ctx.backend->SetNotifyCallback([&ctx](const std::string& eventName, const json& payload) {
        if (ctx.webview) {
            ctx.webview->EmitEvent(eventName, payload);
        }
    });

    SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)&ctx);
    AddTrayIcon(hwnd, &ctx);

    ctx.backend->SetAutostartMode(startAutostart);
    ctx.backend->Start();
    ctx.webview->Initialize();

    if (startMinimized && ctx.backend->MinimizeToTray()) {
        // Stay hidden in the system tray during --minimized autostart.
    } else if (startMinimized) {
        ShowWindow(hwnd, SW_SHOWMINNOACTIVE);
        UpdateWindow(hwnd);
    } else {
        ShowWindow(hwnd, nCmdShow);
        UpdateWindow(hwnd);
    }

    MSG msg = {};
    while (GetMessageW(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    ctx.webview.reset();
    ctx.backend.reset();

    if (hMutex) CloseHandle(hMutex);
    Gdiplus::GdiplusShutdown(gdiplusToken);
    CoUninitialize();
    return (int)msg.wParam;
}
