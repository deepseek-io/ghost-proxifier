#pragma once

#include <windows.h>
#include <atomic>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <queue>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

struct ICoreWebView2Environment;
struct ICoreWebView2Controller;
struct ICoreWebView2;

constexpr UINT WM_APP_WEBVIEW_DISPATCH = WM_APP + 101;
constexpr UINT WM_APP_FORCE_EXIT       = WM_APP + 103;

class Backend;

class WebViewHost {
public:
    WebViewHost(HWND hwnd, Backend* backend);
    ~WebViewHost();

    bool Initialize();
    void Resize(int width, int height);
    void SetVisible(bool visible);
    void NotifyWindowPositionChanged();
    void EmitEvent(const std::string& eventName, const nlohmann::json& payload);
    void ProcessDispatchQueue();
    void NotifyDroppedFiles(const std::vector<std::wstring>& paths);

private:
    void OnEnvironmentCreated(HRESULT result, ICoreWebView2Environment* env);
    void OnControllerCreated(HRESULT result, ICoreWebView2Controller* controller);
    void HandleWebMessage(const std::wstring& jsonText, const std::vector<std::wstring>& extraFilePaths);
    void EnqueueJsonMessage(const std::string& utf8Json);

    HWND m_hwnd = NULL;
    Backend* m_backend = nullptr;
    ICoreWebView2Controller* m_controller = nullptr;
    ICoreWebView2* m_webview = nullptr;

    std::mutex m_queueMutex;
    std::queue<std::string> m_outboundQueue;
    bool m_ready = false;
    bool m_visible = false;

    // G-06: RPC worker threads capture `this`; the destructor waits for them.
    std::mutex m_inflightMutex;
    std::condition_variable m_inflightCv;
    int m_inflight = 0;
    std::atomic<bool> m_closing{ false };

    // G-08: state-changing RPCs run one at a time so their read-modify-write
    // sequences and the states they return cannot interleave.
    std::mutex m_mutationMutex;

    friend class EnvCreatedHandler;
    friend class ControllerCreatedHandler;
    friend class WebMessageHandler;
};
