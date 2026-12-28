#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <shellapi.h>
#include <atomic>
#include <thread>

#include "WebView2.h"
#include "webview_host.h"
#include "backend.h"
#include "process_manager.h"

// G-10: the only origin allowed to host the UI and talk to the backend.
static const wchar_t kAppOrigin[] = L"https://app.ghost.local/";

static bool StartsWithI(const wchar_t* s, const wchar_t* prefix) {
    if (!s || !prefix) return false;
    size_t n = wcslen(prefix);
    return _wcsnicmp(s, prefix, n) == 0;
}

static bool IsTrustedAppUri(const wchar_t* uri) {
    // blob: URLs created by the page itself (CSV export) carry the app origin.
    return StartsWithI(uri, kAppOrigin) || StartsWithI(uri, L"blob:https://app.ghost.local/");
}

// ---- Lightweight COM callback helpers (no WIL/WRL dependency) ----

class EnvCreatedHandler : public ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler {
public:
    explicit EnvCreatedHandler(WebViewHost* host) : m_host(host) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (riid == IID_IUnknown || riid == __uuidof(ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler)) {
            *ppv = static_cast<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++m_ref; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG c = --m_ref;
        if (c == 0) delete this;
        return c;
    }
    HRESULT STDMETHODCALLTYPE Invoke(HRESULT result, ICoreWebView2Environment* env) override {
        if (m_host) m_host->OnEnvironmentCreated(result, env);
        return S_OK;
    }
private:
    std::atomic<ULONG> m_ref{ 1 };
    WebViewHost* m_host;
};

class ControllerCreatedHandler : public ICoreWebView2CreateCoreWebView2ControllerCompletedHandler {
public:
    explicit ControllerCreatedHandler(WebViewHost* host) : m_host(host) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (riid == IID_IUnknown || riid == __uuidof(ICoreWebView2CreateCoreWebView2ControllerCompletedHandler)) {
            *ppv = static_cast<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++m_ref; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG c = --m_ref;
        if (c == 0) delete this;
        return c;
    }
    HRESULT STDMETHODCALLTYPE Invoke(HRESULT result, ICoreWebView2Controller* controller) override {
        if (m_host) m_host->OnControllerCreated(result, controller);
        return S_OK;
    }
private:
    std::atomic<ULONG> m_ref{ 1 };
    WebViewHost* m_host;
};

class WebMessageHandler : public ICoreWebView2WebMessageReceivedEventHandler {
public:
    explicit WebMessageHandler(WebViewHost* host) : m_host(host) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (riid == IID_IUnknown || riid == __uuidof(ICoreWebView2WebMessageReceivedEventHandler)) {
            *ppv = static_cast<ICoreWebView2WebMessageReceivedEventHandler*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++m_ref; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG c = --m_ref;
        if (c == 0) delete this;
        return c;
    }
    HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2* /*sender*/, ICoreWebView2WebMessageReceivedEventArgs* args) override {
        if (!m_host || !args) return S_OK;

        // G-10: only the bundled UI may drive the backend (inject, terminate, ...).
        LPWSTR source = nullptr;
        if (FAILED(args->get_Source(&source)) || !source) return S_OK;
        bool trusted = StartsWithI(source, kAppOrigin);
        CoTaskMemFree(source);
        if (!trusted) return S_OK;

        LPWSTR rawMsg = nullptr;
        if (FAILED(args->get_WebMessageAsJson(&rawMsg)) || !rawMsg) return S_OK;
        std::wstring msg(rawMsg);
        CoTaskMemFree(rawMsg);

        // Extract dropped file paths if sent via postMessageWithAdditionalObjects
        std::vector<std::wstring> extraPaths;
        ICoreWebView2WebMessageReceivedEventArgs2* args2 = nullptr;
        if (SUCCEEDED(args->QueryInterface(IID_PPV_ARGS(&args2))) && args2) {
            ICoreWebView2ObjectCollectionView* objs = nullptr;
            if (SUCCEEDED(args2->get_AdditionalObjects(&objs)) && objs) {
                UINT count = 0;
                objs->get_Count(&count);
                for (UINT i = 0; i < count; ++i) {
                    IUnknown* unk = nullptr;
                    if (SUCCEEDED(objs->GetValueAtIndex(i, &unk)) && unk) {
                        ICoreWebView2File* wvFile = nullptr;
                        if (SUCCEEDED(unk->QueryInterface(IID_PPV_ARGS(&wvFile))) && wvFile) {
                            LPWSTR path = nullptr;
                            if (SUCCEEDED(wvFile->get_Path(&path)) && path) {
                                extraPaths.emplace_back(path);
                                CoTaskMemFree(path);
                            }
                            wvFile->Release();
                        }
                        unk->Release();
                    }
                }
                objs->Release();
            }
            args2->Release();
        }

        m_host->HandleWebMessage(msg, extraPaths);
        return S_OK;
    }
private:
    std::atomic<ULONG> m_ref{ 1 };
    WebViewHost* m_host;
};

// G-10: keep the top-level frame on the bundled UI. Anything else is cancelled.
class NavigationStartingHandler : public ICoreWebView2NavigationStartingEventHandler {
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (riid == IID_IUnknown || riid == __uuidof(ICoreWebView2NavigationStartingEventHandler)) {
            *ppv = static_cast<ICoreWebView2NavigationStartingEventHandler*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++m_ref; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG c = --m_ref;
        if (c == 0) delete this;
        return c;
    }
    HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2* /*sender*/, ICoreWebView2NavigationStartingEventArgs* args) override {
        if (!args) return S_OK;
        LPWSTR uri = nullptr;
        bool allow = false;
        if (SUCCEEDED(args->get_Uri(&uri)) && uri) {
            allow = IsTrustedAppUri(uri);
            CoTaskMemFree(uri);
        }
        if (!allow) args->put_Cancel(TRUE);
        return S_OK;
    }
private:
    std::atomic<ULONG> m_ref{ 1 };
};

// G-10: never let the page spawn extra WebView windows. http(s) links are
// handed to the user's default browser instead.
class NewWindowRequestedHandler : public ICoreWebView2NewWindowRequestedEventHandler {
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (riid == IID_IUnknown || riid == __uuidof(ICoreWebView2NewWindowRequestedEventHandler)) {
            *ppv = static_cast<ICoreWebView2NewWindowRequestedEventHandler*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++m_ref; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG c = --m_ref;
        if (c == 0) delete this;
        return c;
    }
    HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2* /*sender*/, ICoreWebView2NewWindowRequestedEventArgs* args) override {
        if (!args) return S_OK;
        args->put_Handled(TRUE);  // suppress the new window
        LPWSTR uri = nullptr;
        if (SUCCEEDED(args->get_Uri(&uri)) && uri) {
            if (StartsWithI(uri, L"https://") || StartsWithI(uri, L"http://")) {
                ShellExecuteW(NULL, L"open", uri, NULL, NULL, SW_SHOWNORMAL);
            }
            CoTaskMemFree(uri);
        }
        return S_OK;
    }
private:
    std::atomic<ULONG> m_ref{ 1 };
};

// ---- WebViewHost implementation ----

WebViewHost::WebViewHost(HWND hwnd, Backend* backend)
    : m_hwnd(hwnd), m_backend(backend) {}

WebViewHost::~WebViewHost() {
    // G-06: stop accepting new RPCs and wait for in-flight workers, which use
    // both `this` and m_backend. main.cpp destroys us before the Backend, so
    // the Backend stays valid for the whole wait. Bounded to avoid hanging exit.
    m_closing.store(true);
    {
        std::unique_lock<std::mutex> lk(m_inflightMutex);
        m_inflightCv.wait_for(lk, std::chrono::seconds(15), [this] { return m_inflight == 0; });
    }
    if (m_webview) {
        m_webview->Release();
        m_webview = nullptr;
    }
    if (m_controller) {
        m_controller->Close();
        m_controller->Release();
        m_controller = nullptr;
    }
}

bool WebViewHost::Initialize() {
    wchar_t localAppData[MAX_PATH] = {};
    std::wstring userDataFolder;
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, NULL, 0, localAppData))) {
        userDataFolder = std::wstring(localAppData) + L"\\GhostProxifierGUI\\WebView2";
    } else {
        userDataFolder = GetExeDirectory() + L"WebView2Data";
    }

    auto* handler = new EnvCreatedHandler(this);
    HRESULT hr = CreateCoreWebView2EnvironmentWithOptions(
        nullptr,
        userDataFolder.c_str(),
        nullptr,
        handler);
    handler->Release();
    return SUCCEEDED(hr);
}

void WebViewHost::OnEnvironmentCreated(HRESULT result, ICoreWebView2Environment* env) {
    if (FAILED(result) || !env) {
        MessageBoxW(
            m_hwnd,
            L"未能初始化 Microsoft Edge WebView2 Runtime。\n请确认系统已安装 WebView2 Runtime（Windows 11 默认自带）。",
            L"Ghost Proxifier",
            MB_ICONERROR | MB_OK);
        return;
    }

    auto* ctrlHandler = new ControllerCreatedHandler(this);
    env->CreateCoreWebView2Controller(m_hwnd, ctrlHandler);
    ctrlHandler->Release();
}

void WebViewHost::OnControllerCreated(HRESULT result, ICoreWebView2Controller* controller) {
    if (FAILED(result) || !controller) return;

    m_controller = controller;
    m_controller->AddRef();

    if (FAILED(m_controller->get_CoreWebView2(&m_webview)) || !m_webview) return;

    ICoreWebView2Settings* settings = nullptr;
    if (SUCCEEDED(m_webview->get_Settings(&settings)) && settings) {
        settings->put_AreDefaultContextMenusEnabled(FALSE);
        settings->put_IsStatusBarEnabled(FALSE);
        settings->put_IsZoomControlEnabled(FALSE);
#ifdef _DEBUG
        settings->put_AreDevToolsEnabled(TRUE);
#else
        settings->put_AreDevToolsEnabled(FALSE);  // G-10: no DevTools in release builds
#endif
        settings->Release();
    }

    // Map local ui/ folder to https://app.ghost.local/
    ICoreWebView2_3* webview3 = nullptr;
    if (SUCCEEDED(m_webview->QueryInterface(IID_PPV_ARGS(&webview3))) && webview3) {
        std::wstring uiDir = GetExeDirectory() + L"ui";
        webview3->SetVirtualHostNameToFolderMapping(
            L"app.ghost.local",
            uiDir.c_str(),
            COREWEBVIEW2_HOST_RESOURCE_ACCESS_KIND_ALLOW);
        webview3->Release();
    }

    EventRegistrationToken token = {};
    auto* msgHandler = new WebMessageHandler(this);
    m_webview->add_WebMessageReceived(msgHandler, &token);
    msgHandler->Release();

    EventRegistrationToken navToken = {};
    auto* navHandler = new NavigationStartingHandler();
    m_webview->add_NavigationStarting(navHandler, &navToken);
    navHandler->Release();

    EventRegistrationToken newWinToken = {};
    auto* newWinHandler = new NewWindowRequestedHandler();
    m_webview->add_NewWindowRequested(newWinHandler, &newWinToken);
    newWinHandler->Release();

    RECT rc = {};
    if (GetClientRect(m_hwnd, &rc) && rc.right > rc.left && rc.bottom > rc.top) {
        Resize(rc.right - rc.left, rc.bottom - rc.top);
    }

    const bool visible = (IsWindowVisible(m_hwnd) != FALSE) && (IsIconic(m_hwnd) == FALSE);
    m_controller->put_IsVisible(visible ? TRUE : FALSE);
    m_visible = visible;
    if (visible) {
        m_controller->NotifyParentWindowPositionChanged();
    }

    m_ready = true;
    m_webview->Navigate(L"https://app.ghost.local/index.html");
}

void WebViewHost::Resize(int width, int height) {
    if (!m_controller) return;
    RECT bounds = { 0, 0, width, height };
    m_controller->put_Bounds(bounds);
}

void WebViewHost::SetVisible(bool visible) {
    if (!m_controller) return;
    if (visible) {
        if (!m_visible) {
            RECT rc = {};
            if (GetClientRect(m_hwnd, &rc) && rc.right > rc.left && rc.bottom > rc.top) {
                Resize(rc.right - rc.left, rc.bottom - rc.top);
            }
            if (SUCCEEDED(m_controller->put_IsVisible(TRUE))) {
                m_visible = true;
            }
            m_controller->NotifyParentWindowPositionChanged();
        }
    } else if (m_visible) {
        if (SUCCEEDED(m_controller->put_IsVisible(FALSE))) {
            m_visible = false;
        }
    }
}

void WebViewHost::NotifyWindowPositionChanged() {
    if (m_controller) {
        m_controller->NotifyParentWindowPositionChanged();
    }
}

void WebViewHost::EnqueueJsonMessage(const std::string& utf8Json) {
    {
        std::lock_guard<std::mutex> lock(m_queueMutex);
        m_outboundQueue.push(utf8Json);
    }
    PostMessageW(m_hwnd, WM_APP_WEBVIEW_DISPATCH, 0, 0);
}

void WebViewHost::ProcessDispatchQueue() {
    if (!m_ready || !m_webview) return;
    std::queue<std::string> local;
    {
        std::lock_guard<std::mutex> lock(m_queueMutex);
        std::swap(local, m_outboundQueue);
    }
    while (!local.empty()) {
        std::wstring wjson = Utf8ToWide(local.front());
        local.pop();
        m_webview->PostWebMessageAsJson(wjson.c_str());
    }
}

// Never throw on invalid UTF-8 coming from UDP telemetry or OS strings.
static std::string SafeDump(const nlohmann::json& j) {
    return j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

void WebViewHost::EmitEvent(const std::string& eventName, const nlohmann::json& payload) {
    if (!m_ready) return;
    try {
        nlohmann::json msg = {
            {"type", "event"},
            {"event", eventName},
            {"data", payload}
        };
        EnqueueJsonMessage(SafeDump(msg));
    } catch (...) {
        // Dropping one event is preferable to terminating the GUI.
    }
}

// Runs one RPC and always produces a response, even if the handler throws.
static std::string RunRpcSafely(Backend* backend, uint64_t id, const std::string& method, const nlohmann::json& params) {
    nlohmann::json res;
    try {
        res = backend->HandleRpc(method, params);
    } catch (const std::exception& e) {
        res = { {"ok", false}, {"error", std::string("Internal error in ") + method + ": " + e.what()} };
    } catch (...) {
        res = { {"ok", false}, {"error", std::string("Internal error in ") + method} };
    }
    nlohmann::json resp = {
        {"type", "rpcResponse"},
        {"id", id},
        {"result", res}
    };
    try {
        return SafeDump(resp);
    } catch (...) {
        nlohmann::json fallback = {
            {"type", "rpcResponse"},
            {"id", id},
            {"result", { {"ok", false}, {"error", "Failed to serialize response"} }}
        };
        return SafeDump(fallback);
    }
}

void WebViewHost::NotifyDroppedFiles(const std::vector<std::wstring>& paths) {
    if (!m_backend || paths.empty()) return;
    nlohmann::json items = m_backend->ResolveDroppedPaths(paths);
    if (!items.empty()) {
        EmitEvent("filesDropped", { {"items", items} });
    }
}

void WebViewHost::HandleWebMessage(const std::wstring& jsonText, const std::vector<std::wstring>& extraFilePaths) {
    if (!m_backend) return;

    nlohmann::json req;
    std::string type, method;
    uint64_t id = 0;
    nlohmann::json params = nlohmann::json::object();
    try {
        req = nlohmann::json::parse(WideToUtf8(jsonText));
        if (!req.is_object()) return;
        if (req.contains("type") && req["type"].is_string()) type = req["type"].get<std::string>();
        if (type == "dropFiles") {
            NotifyDroppedFiles(extraFilePaths);
            return;
        }
        if (type != "rpc") return;
        if (req.contains("id") && req["id"].is_number_unsigned()) id = req["id"].get<uint64_t>();
        if (req.contains("method") && req["method"].is_string()) method = req["method"].get<std::string>();
        if (req.contains("params") && req["params"].is_object()) params = req["params"];
    } catch (...) {
        return;
    }

    // File picker dialog must run on the UI thread
    if (method == "targets/pickFile") {
        EnqueueJsonMessage(RunRpcSafely(m_backend, id, method, params));
        return;
    }

    if (m_closing.load()) return;

    // Read-only or long-running probes may run concurrently; everything else
    // mutates state and is serialized (G-08).
    static const char* const kConcurrentMethods[] = {
        "state/get", "processes/list", "targets/scanApps", "targets/checkRunning",
        "diagnostics/run", "upstream/test", "upstream/testAll", "upstream/scanLocal",
        "service/status", "app/checkUpdate", "system/getAutostart",
    };
    bool serialize = true;
    for (const char* m : kConcurrentMethods) {
        if (method == m) { serialize = false; break; }
    }

    {
        std::lock_guard<std::mutex> lk(m_inflightMutex);
        ++m_inflight;
    }
    auto finish = [this]() {
        std::lock_guard<std::mutex> lk(m_inflightMutex);
        --m_inflight;
        m_inflightCv.notify_all();
    };

    // Run potentially blocking RPCs (network tests, process scan) off the UI thread
    try {
        std::thread([this, id, method, params, serialize, finish]() {
            try {
                std::string out;
                if (serialize) {
                    std::lock_guard<std::mutex> lk(m_mutationMutex);
                    out = RunRpcSafely(m_backend, id, method, params);
                } else {
                    out = RunRpcSafely(m_backend, id, method, params);
                }
                EnqueueJsonMessage(out);
            } catch (...) {
            }
            finish();
        }).detach();
    } catch (...) {
        finish();
        nlohmann::json err = {
            {"type", "rpcResponse"}, {"id", id},
            {"result", { {"ok", false}, {"error", "Failed to start worker thread"} }}
        };
        EnqueueJsonMessage(SafeDump(err));
    }
}
