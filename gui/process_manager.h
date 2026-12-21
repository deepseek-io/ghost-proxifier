#pragma once

#include <windows.h>
#include <set>
#include <string>
#include <vector>
#include "dashboard_cache.h"

struct RunningProcessItem {
    DWORD pid = 0;
    DWORD parentPid = 0;
    std::wstring name;
    std::wstring fullPath;
    std::wstring windowTitle;
    bool is64Bit = true;
    bool injected = false;
    ULONGLONG creationTicks = 0;
};

struct DashboardInterest {
    std::set<std::wstring> names;
    std::set<DWORD> terminals, heartbeats, changed;
};

struct ProxyLaunchConfig {
    std::string proxyType = "HTTP";
    std::string proxyIp;
    int proxyPort = 7897;
    std::string proxyUser;
    std::string proxyPass;
    std::string nodeName = "Auto";
    std::string dnsIp = "8.8.8.8";
    int dnsPort = 53;
    std::string dnsMode = "dot";
    bool syncHandshake = false;
    bool autoTree = false; // smart mode: core suspends + injects child processes
    int logPort = 0;
    int statsPort = 45002;
    std::string guid;
    std::string udpMode = "block_quic"; // "block_quic" | "socks5_udp" | "direct"
    std::string routeProcesses;
    std::string directProcesses;
    std::string routeDomains;
    std::string directDomains;
};

struct ResolvedShortcut {
    bool ok = false;
    std::wstring targetPath;
    std::wstring args;
    std::wstring workDir;
};

struct DiscoveredAppItem {
    std::string name;
    std::string path;
    std::string args;
    std::string source;
    std::string icon;
};

std::vector<DiscoveredAppItem> ScanInstalledApps();

std::wstring Utf8ToWide(const std::string& s);
std::string WideToUtf8(const std::wstring& w);
std::wstring GetExeDirectory();
std::wstring GetFileNameFromPath(const std::wstring& path);

std::vector<RunningProcessItem> EnumerateProcessesDetailed();
std::vector<RunningProcessItem> EnumerateDashboardProcesses(
    const DashboardInterest& interest, DashboardCache& cache);
std::vector<DWORD> CollectProcessTree(DWORD rootPid);

bool IsPid64Bit(DWORD pid);
bool IsPidInjected(DWORD pid);
std::wstring GetProcessImageName(DWORD pid);
bool GetProcessCreationTimeTicks(DWORD pid, ULONGLONG& outCreationTick);
bool WriteDllConfigFile(const std::wstring& dllDir, const ProxyLaunchConfig& cfg);

// Inject into an already-running process (cross-arch safe via ghost_launcher)
bool InjectProcessByPid(DWORD pid, const ProxyLaunchConfig& cfg, std::string& outError, bool allowElevation = true);

// Launch a new target suspended with per-target GHOST_* environment, inject, and resume
bool LaunchProcessSuspendedAndInject(
    const std::wstring& exePath,
    const std::wstring& args,
    const ProxyLaunchConfig& cfg,
    DWORD& outPid,
    std::string& outError);

// Launch cmd.exe or powershell.exe with proxy DLL injected
bool LaunchProxyTerminal(bool usePowerShell, const ProxyLaunchConfig& cfg, DWORD& outPid, std::string& outError);

// Unload ghost_core* DLL from PID
bool EjectProcessByPid(DWORD pid, std::string& outError);

// Terminate process
bool TerminateProcessByPid(DWORD pid, std::string& outError);

// Windows Service Broker (ghost_watchdog.exe)
struct ServiceStatusInfo {
    bool installed = false;
    bool running = false;
    bool brokerConnected = false;
};
ServiceStatusInfo QueryWatchdogServiceStatus();
bool InstallOrUninstallWatchdogService(bool install, std::string& outError);
bool StartOrStopWatchdogService(bool start, std::string& outError);

// Store / UWP helpers
bool IsUwpTargetPath(const std::string& path);
bool IsUwpTargetPathW(const std::wstring& path);
std::vector<DiscoveredAppItem> ScanUwpAppsViaHelper();

// Resolve .lnk shortcut target & args via COM IShellLinkW
ResolvedShortcut ResolveWindowsShortcut(const std::wstring& lnkPath);

// Show standard Windows file open dialog for .exe / .lnk
std::wstring ShowOpenTargetFileDialog(HWND owner);

// Extract executable icon as "data:image/png;base64,..." (cached in memory)
std::string ExtractIconDataUri(const std::wstring& exePath);
