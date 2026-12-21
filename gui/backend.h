#pragma once

#include <windows.h>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>
#include <atomic>
#include <condition_variable>
#include <functional>
#include <nlohmann/json.hpp>
#include "process_manager.h"

using json = nlohmann::json;

struct UpstreamNode {
    std::string id;
    std::string name;
    std::string type = "Mixed";
    std::string addr;
    std::string username;
    std::string password;
    bool autoCheck = false;
    bool active = false;
    bool builtin = false;
    int latencyMs = -1;     // -1 = untested, -2 = unreachable
    std::string lastCheck;  // HH:MM:SS
};

struct TargetApp {
    std::string id;
    std::string name;
    std::string path;       // UTF-8 full exe path
    std::string args;       // optional CLI args
    std::string nodeId;     // empty = follow global active upstream
    std::string dnsMode = "dot"; // "dot" | "system"
    bool syncHandshake = false;
    bool autoTree = true;
    bool autoLaunch = false;
    std::string udpMode = "block_quic"; // "block_quic" | "socks5_udp" | "direct"
    std::vector<std::string> routeProcesses;
    std::vector<std::string> directProcesses;
    std::vector<std::string> routeDomains;
    std::vector<std::string> directDomains;
};

struct CardGroup {
    std::string id;
    std::string name;
    std::vector<std::string> targetIds;
};

struct DnsSettings {
    bool enabled = true;        // true = dot (proxy tunnel), false = system
    std::string server = "8.8.8.8";
    int port = 53;
    bool blockDoh = true;       // built-in core behavior (informational / strict)
};

struct AppSettings {
    std::string language = "zh-CN"; // "zh-CN" | "en"
    std::string checkUrl = "http://www.google.com/generate_204";
    int checkIntervalSec = 60;
    std::string logLevel = "info";
    bool minimizeToTray = true;
    bool strictDns = true;
    bool onboardingDone = false;
};

struct ProcessLiveStats {
    std::string guid;
    DWORD pid = 0;
    DWORD ppid = 0;
    uint64_t up = 0;
    uint64_t down = 0;
    int latency = -1;
    int conns = 0;
    std::string node = "Direct";
    std::string dns = "System";
    DWORD lastUpdateTick = 0;
};

struct LogEntry {
    uint64_t seq = 0;
    uint64_t receivedMs = 0;
    std::string time;
    std::string tag;
    std::string text;
};

struct DnsRecordEntry {
    std::string time;
    std::string domain;
    std::string ips;
    std::string kind; // "Proxy" | "Cache" | "Query"
};

struct ThroughputPoint {
    std::string label;
    uint64_t upBytesPerSec = 0;
    uint64_t downBytesPerSec = 0;
};

class Backend {
public:
    Backend();
    ~Backend();

    void Start();
    void Stop();
    void SetAutostartMode(bool enabled);

    void SetNotifyCallback(std::function<void(const std::string& eventName, const json& data)> cb);
    json HandleRpc(const std::string& method, const json& params);

    bool MinimizeToTray() const;
    json ResolveDroppedPaths(const std::vector<std::wstring>& paths);

private:
    void LoadConfig();
    void SaveConfig();
    void EnsureDefaultConfig();

    void TelemetryLoop();
    void WatcherLoop();
    void AutostartSchedulerLoop();
    void HandleUdpPacket(const char* buf, int len);
    void ParseStatsPacket(const std::string& msg);
    void AppendLogLine(const std::string& line);
    void SampleThroughput();

    json BuildDashboardState(const std::vector<DWORD>& changed = {});
    json BuildProcessListJson(bool injectedOnly);
    json BuildTargetsJson(const std::vector<RunningProcessItem>& running);

    void BuildLaunchConfig(const std::string& preferredNodeId, const std::string& dnsMode, bool syncHandshake, bool autoTree, const std::string& guid, ProxyLaunchConfig& outCfg) const;
    void BuildLaunchConfigForTarget(const TargetApp& app, ProxyLaunchConfig& outCfg) const;
    UpstreamNode FindUpstreamSnapshot(const std::string& preferredNodeId) const;
    int TestSingleUpstream(const UpstreamNode& node, const std::string& checkUrl);
    void RunAutoChecksIfDue();
#ifdef GHOST_ENABLE_OFFICIAL_IMPORT
    json ImportOfficialConfig(const std::string& customDirUtf8);
#endif

    mutable std::mutex m_mutex;
    // G-05: held across snapshot + write in SaveConfig so an older snapshot can
    // never overwrite a newer one. Lock order: m_saveMutex -> m_mutex.
    std::mutex m_saveMutex;
    std::mutex m_dashboardScanMutex;
    DashboardCache m_dashboardCache;
    DnsSettings m_dns;
    std::vector<UpstreamNode> m_upstreams;
    std::vector<TargetApp> m_targets;
    std::vector<CardGroup> m_groups;
    std::vector<DWORD> m_terminalPids;
    AppSettings m_settings;

    std::map<DWORD, ProcessLiveStats> m_liveStats;
    std::deque<LogEntry> m_logs;
    std::deque<DnsRecordEntry> m_dnsLogs;
    std::deque<ThroughputPoint> m_throughput;
    uint64_t m_logSeq = 0;
    uint64_t m_stateRev = 0;  // guarded by m_mutex (G-08)
    uint64_t m_prevTotalUp = 0;
    uint64_t m_prevTotalDown = 0;
    DWORD m_lastSampleTick = 0;
    ULONGLONG m_lastAutoCheckTick = 0;

    // Auto-tree tracking: root target PID -> discovered children.
    // knownPids maps PID -> process creation time (FILETIME ticks) so a reused
    // PID is detected as a new process rather than an already-injected one.
    struct WatchedRoot {
        DWORD rootPid = 0;
        std::string targetId;
        std::map<DWORD, ULONGLONG> knownPids;
    };
    std::vector<WatchedRoot> m_watchedRoots;

    // 60s UpdateGuard post-exit watcher for auto-updating Electron/installer apps.
    struct UpdateGuardEntry {
        std::string targetId;
        std::string targetName;
        std::wstring targetPathKey;
        std::wstring installDirPrefix;
        std::wstring exeBaseName;
        ULONGLONG armedFileTimeTicks = 0;
        ULONGLONG expiresTickMs = 0;
        std::set<DWORD> seenPids;
    };
    std::vector<UpdateGuardEntry> m_updateGuards;
    std::map<std::string, ULONGLONG> m_manualStopUntilMs;

    uintptr_t m_statsSock = ~static_cast<uintptr_t>(0);
    uintptr_t m_logSock = ~static_cast<uintptr_t>(0);
    int m_logPort = 0;

    std::atomic<bool> m_running{ false };
    bool m_autostartMode = false;
    std::thread m_telemetryThread;
    std::thread m_watcherThread;
    std::thread m_autostartThread;
    std::mutex m_autostartMutex;
    std::condition_variable m_autostartCv;

    // G-06: background (detached) workers that touch `this`. The destructor
    // waits for them so they never run against a destroyed Backend.
    std::mutex m_bgMutex;
    std::condition_variable m_bgCv;
    int m_bgTasks = 0;
    std::function<void(const std::string&, const json&)> m_notifyCb;
    HWND m_mainHwnd = NULL;

public:
    void SetMainHwnd(HWND hwnd) { m_mainHwnd = hwnd; }
};
