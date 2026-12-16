#pragma once

#include <windows.h>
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

class Backend;

class WebViewHost {
public:
    WebViewHost(HWND hwnd, Backend* backend);
    ~WebViewHost();

    bool Initialize();
    void Resize(int width, int height);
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

    friend class EnvCreatedHandler;
    friend class ControllerCreatedHandler;
    friend class WebMessageHandler;
};
