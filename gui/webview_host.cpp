#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <atomic>
#include <thread>

#include "WebView2.h"
#include "webview_host.h"
#include "backend.h"
#include "process_manager.h"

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

// ---- WebViewHost implementation ----

WebViewHost::WebViewHost(HWND hwnd, Backend* backend)
    : m_hwnd(hwnd), m_backend(backend) {}

WebViewHost::~WebViewHost() {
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
        settings->put_AreDevToolsEnabled(TRUE);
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

    RECT rc = {};
    GetClientRect(m_hwnd, &rc);
    Resize(rc.right - rc.left, rc.bottom - rc.top);

    m_ready = true;
    m_webview->Navigate(L"https://app.ghost.local/index.html");
}

void WebViewHost::Resize(int width, int height) {
    if (!m_controller) return;
    RECT bounds = { 0, 0, width, height };
    m_controller->put_Bounds(bounds);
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

void WebViewHost::EmitEvent(const std::string& eventName, const nlohmann::json& payload) {
    if (!m_ready) return;
    nlohmann::json msg = {
        {"type", "event"},
        {"event", eventName},
        {"data", payload}
    };
    EnqueueJsonMessage(msg.dump());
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
    try {
        req = nlohmann::json::parse(WideToUtf8(jsonText));
    } catch (...) {
        return;
    }

    std::string type = req.value("type", "");
    if (type == "dropFiles") {
        NotifyDroppedFiles(extraFilePaths);
        return;
    }

    if (type != "rpc") return;
    uint64_t id = req.value("id", (uint64_t)0);
    std::string method = req.value("method", "");
    nlohmann::json params = req.value("params", nlohmann::json::object());

    // File picker dialog must run on the UI thread
    if (method == "targets/pickFile") {
        nlohmann::json res = m_backend->HandleRpc(method, params);
        nlohmann::json resp = {
            {"type", "rpcResponse"},
            {"id", id},
            {"result", res}
        };
        EnqueueJsonMessage(resp.dump());
        return;
    }

    // Run potentially blocking RPCs (network tests, process scan) off the UI thread
    std::thread([this, id, method, params]() {
        nlohmann::json res = m_backend->HandleRpc(method, params);
        nlohmann::json resp = {
            {"type", "rpcResponse"},
            {"id", id},
            {"result", res}
        };
        EnqueueJsonMessage(resp.dump());
    }).detach();
}
