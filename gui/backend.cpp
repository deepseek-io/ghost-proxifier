#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <sstream>

#include "backend.h"
#include "process_manager.h"

#pragma comment(lib, "ws2_32.lib")

static std::string CurrentTimeHMS() {
    std::time_t now = std::time(nullptr);
    std::tm tmNow = {};
    localtime_s(&tmNow, &now);
    char buf[16];
    snprintf(buf, sizeof(buf), "%02d:%02d:%02d", tmNow.tm_hour, tmNow.tm_min, tmNow.tm_sec);
    return buf;
}

static std::string GenerateShortId(const char* prefix) {
    static std::atomic<uint32_t> seq{ 1 };
    char buf[64];
    snprintf(buf, sizeof(buf), "%s_%llu_%u", prefix, (unsigned long long)GetTickCount64(), seq.fetch_add(1));
    return buf;
}

static std::string ToLowerAscii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return (char)std::tolower(c); });
    return s;
}

Backend::Backend() {
    WSADATA wsa = {};
    WSAStartup(MAKEWORD(2, 2), &wsa);

    // Pre-seed 60 empty throughput slots so chart starts aligned
    for (int i = 0; i < 60; ++i) {
        m_throughput.push_back(ThroughputPoint{ "", 0, 0 });
    }
    LoadConfig();
}

Backend::~Backend() {
    Stop();
    WSACleanup();
}

void Backend::SetNotifyCallback(std::function<void(const std::string&, const json&)> cb) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_notifyCb = std::move(cb);
}

bool Backend::MinimizeToTray() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_settings.minimizeToTray;
}

void Backend::EnsureDefaultConfig() {
    if (m_upstreams.empty()) {
        m_upstreams = {
            {"clash", "Clash Verge Rev", "Mixed", "127.0.0.1:7897", true, true, -1, ""},
            {"v2rayn", "v2rayN", "Mixed", "127.0.0.1:10807", false, true, -1, ""},
            {"nekobox", "NekoBox", "Mixed", "127.0.0.1:2080", false, true, -1, ""},
            {"clashwin", "Clash for Windows", "Mixed", "127.0.0.1:7890", false, true, -1, ""},
        };
    }
}

void Backend::LoadConfig() {
    std::wstring cfgPath = GetExeDirectory() + L"config.json";
    std::ifstream f(cfgPath.c_str());
    json cfg = json::object();
    if (f.is_open()) {
        try {
            cfg = json::parse(f);
        } catch (...) {
            cfg = json::object();
        }
    }

    std::lock_guard<std::mutex> lock(m_mutex);

    if (cfg.contains("dns") && cfg["dns"].is_object()) {
        m_dns.enabled = cfg["dns"].value("enabled", true);
        m_dns.server = cfg["dns"].value("server", "8.8.8.8");
        m_dns.port = cfg["dns"].value("port", 53);
        m_dns.blockDoh = cfg["dns"].value("blockDoh", true);
    }

    m_upstreams.clear();
    if (cfg.contains("upstream") && cfg["upstream"].is_array()) {
        for (const auto& u : cfg["upstream"]) {
            UpstreamNode node;
            node.id = u.value("id", GenerateShortId("node"));
            node.name = u.value("name", node.id);
            node.type = u.value("type", "HTTP");
            node.addr = u.value("addr", "127.0.0.1:7897");
            node.active = u.value("active", false);
            node.builtin = u.value("builtin", false);
            m_upstreams.push_back(std::move(node));
        }
    }
    EnsureDefaultConfig();

    m_targets.clear();
    if (cfg.contains("targets") && cfg["targets"].is_array()) {
        for (const auto& t : cfg["targets"]) {
            if (!t.is_object()) continue;
            TargetApp app;
            app.id = t.value("id", GenerateShortId("app"));
            app.name = t.value("name", "");
            app.path = t.value("path", "");
            app.args = t.value("args", "");
            app.nodeId = t.value("nodeId", "");
            app.dnsMode = t.value("dnsMode", "dot");
            app.syncHandshake = t.value("syncHandshake", false);
            app.autoTree = t.value("autoTree", true);
            if (!app.path.empty()) {
                if (app.name.empty()) {
                    app.name = WideToUtf8(GetFileNameFromPath(Utf8ToWide(app.path)));
                }
                m_targets.push_back(std::move(app));
            }
        }
    }

    m_groups.clear();
    if (cfg.contains("groups") && cfg["groups"].is_array()) {
        for (const auto& g : cfg["groups"]) {
            if (!g.is_object()) continue;
            CardGroup grp;
            grp.id = g.value("id", GenerateShortId("grp"));
            grp.name = g.value("name", "新建卡片组");
            if (g.contains("targetIds") && g["targetIds"].is_array()) {
                for (const auto& tid : g["targetIds"]) {
                    if (tid.is_string()) grp.targetIds.push_back(tid.get<std::string>());
                }
            }
            if (!grp.targetIds.empty()) {
                m_groups.push_back(std::move(grp));
            }
        }
    }

    if (cfg.contains("settings") && cfg["settings"].is_object()) {
        const auto& s = cfg["settings"];
        m_settings.checkUrl = s.value("checkUrl", "http://www.google.com/generate_204");
        m_settings.checkIntervalSec = s.value("checkIntervalSec", 60);
        m_settings.logLevel = s.value("logLevel", "info");
        m_settings.minimizeToTray = s.value("minimizeToTray", true);
        m_settings.strictDns = s.value("strictDns", true);
    }
}

void Backend::SaveConfig() {
    json cfg;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        cfg["dns"] = {
            {"enabled", m_dns.enabled},
            {"server", m_dns.server},
            {"port", m_dns.port},
            {"blockDoh", m_dns.blockDoh}
        };

        json upArr = json::array();
        for (const auto& u : m_upstreams) {
            upArr.push_back({
                {"id", u.id},
                {"name", u.name},
                {"type", u.type},
                {"addr", u.addr},
                {"active", u.active},
                {"builtin", u.builtin}
            });
        }
        cfg["upstream"] = std::move(upArr);

        json tgtArr = json::array();
        for (const auto& t : m_targets) {
            tgtArr.push_back({
                {"id", t.id},
                {"name", t.name},
                {"path", t.path},
                {"args", t.args},
                {"nodeId", t.nodeId},
                {"dnsMode", t.dnsMode},
                {"syncHandshake", t.syncHandshake},
                {"autoTree", t.autoTree}
            });
        }
        cfg["targets"] = std::move(tgtArr);

        json grpArr = json::array();
        for (const auto& g : m_groups) {
            grpArr.push_back({
                {"id", g.id},
                {"name", g.name},
                {"targetIds", g.targetIds}
            });
        }
        cfg["groups"] = std::move(grpArr);

        cfg["settings"] = {
            {"checkUrl", m_settings.checkUrl},
            {"checkIntervalSec", m_settings.checkIntervalSec},
            {"logLevel", m_settings.logLevel},
            {"minimizeToTray", m_settings.minimizeToTray},
            {"strictDns", m_settings.strictDns}
        };
    }

    std::wstring cfgPath = GetExeDirectory() + L"config.json";
    std::ofstream f(cfgPath.c_str());
    if (f.is_open()) {
        f << cfg.dump(2);
    }
}

void Backend::Start() {
    if (m_running.exchange(true)) return;

    // Bind stats UDP socket (45002)
    SOCKET statsSock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (statsSock != INVALID_SOCKET) {
        sockaddr_in addr = {};
        addr.sin_family = AF_INET;
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        addr.sin_port = htons(45002);
        if (bind(statsSock, (sockaddr*)&addr, sizeof(addr)) != 0) {
            closesocket(statsSock);
            statsSock = INVALID_SOCKET;
        } else {
            u_long nb = 1;
            ioctlsocket(statsSock, FIONBIO, &nb);
        }
    }
    m_statsSock = (uintptr_t)statsSock;

    // Bind dynamic UDP log socket
    SOCKET logSock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (logSock != INVALID_SOCKET) {
        sockaddr_in addr = {};
        addr.sin_family = AF_INET;
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        addr.sin_port = 0;
        if (bind(logSock, (sockaddr*)&addr, sizeof(addr)) == 0) {
            int len = sizeof(addr);
            getsockname(logSock, (sockaddr*)&addr, &len);
            m_logPort = ntohs(addr.sin_port);
            u_long nb = 1;
            ioctlsocket(logSock, FIONBIO, &nb);
        } else {
            closesocket(logSock);
            logSock = INVALID_SOCKET;
        }
    }
    m_logSock = (uintptr_t)logSock;

    m_lastSampleTick = GetTickCount();
    m_telemetryThread = std::thread(&Backend::TelemetryLoop, this);
    m_watcherThread = std::thread(&Backend::WatcherLoop, this);
}

void Backend::Stop() {
    if (!m_running.exchange(false)) return;
    SOCKET statsSock = (SOCKET)m_statsSock;
    SOCKET logSock = (SOCKET)m_logSock;
    if (statsSock != INVALID_SOCKET) {
        closesocket(statsSock);
        m_statsSock = (uintptr_t)INVALID_SOCKET;
    }
    if (logSock != INVALID_SOCKET) {
        closesocket(logSock);
        m_logSock = (uintptr_t)INVALID_SOCKET;
    }
    if (m_telemetryThread.joinable()) m_telemetryThread.join();
    if (m_watcherThread.joinable()) m_watcherThread.join();
}

void Backend::HandleUdpPacket(const char* buf, int len) {
    if (!buf || len <= 0) return;
    std::string msg(buf, len);
    while (!msg.empty() && (msg.back() == '\n' || msg.back() == '\r')) {
        msg.pop_back();
    }
    if (msg.empty()) return;

    if (msg.rfind("[stats]", 0) == 0) {
        ParseStatsPacket(msg);
    } else {
        AppendLogLine(msg);
    }
}

void Backend::ParseStatsPacket(const std::string& msg) {
    ProcessLiveStats st;
    size_t pos = 7;
    while (pos < msg.size() && msg[pos] == ' ') pos++;
    while (pos < msg.size()) {
        size_t eq = msg.find(':', pos);
        if (eq == std::string::npos) break;
        std::string key = msg.substr(pos, eq - pos);
        size_t bar = msg.find('|', eq + 1);
        if (bar == std::string::npos) bar = msg.size();
        std::string val = msg.substr(eq + 1, bar - eq - 1);

        if (key == "pid") st.pid = (DWORD)strtoul(val.c_str(), nullptr, 10);
        else if (key == "ppid") st.ppid = (DWORD)strtoul(val.c_str(), nullptr, 10);
        else if (key == "guid") st.guid = val;
        else if (key == "up") st.up = strtoull(val.c_str(), nullptr, 10);
        else if (key == "down") st.down = strtoull(val.c_str(), nullptr, 10);
        else if (key == "lat") st.latency = atoi(val.c_str());
        else if (key == "conns") st.conns = atoi(val.c_str());
        else if (key == "node") st.node = val;
        else if (key == "dns") st.dns = val;

        pos = bar + 1;
    }

    if (st.pid == 0) return;
    st.lastUpdateTick = GetTickCount();

    std::lock_guard<std::mutex> lock(m_mutex);
    m_liveStats[st.pid] = std::move(st);
}

void Backend::AppendLogLine(const std::string& line) {
    LogEntry entry;
    entry.seq = ++m_logSeq;
    entry.time = CurrentTimeHMS();
    entry.text = line;

    // Extract tag like [DNS-Proxy], [Proxy], [Init]
    size_t firstOpen = line.find('[');
    size_t scan = 0;
    while (firstOpen != std::string::npos) {
        size_t close = line.find(']', firstOpen + 1);
        if (close == std::string::npos) break;
        std::string token = line.substr(firstOpen + 1, close - firstOpen - 1);
        // Skip relative timestamp & PID:TID headers
        if (token.find('.') == std::string::npos && token.find(':') == std::string::npos) {
            entry.tag = token;
            break;
        }
        scan = close + 1;
        firstOpen = line.find('[', scan);
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    m_logs.push_back(entry);
    if (m_logs.size() > 400) {
        m_logs.pop_front();
    }

    // Parse DNS records from [DNS-Proxy] / [DNS] lines
    // e.g. "[DNS-Proxy] resolved: example.com -> [1.2.3.4] (1 IPs)"
    // or   "[DNS] Query: example.com -> A: [1.2.3.4]"
    size_t arrow = line.find(" -> ");
    if (arrow != std::string::npos && entry.tag.find("DNS") != std::string::npos) {
        std::string domain;
        size_t resPos = line.find("resolved: ");
        size_t qPos = line.find("Query: ");
        if (resPos != std::string::npos && resPos + 10 < arrow) {
            domain = line.substr(resPos + 10, arrow - (resPos + 10));
        } else if (qPos != std::string::npos && qPos + 7 < arrow) {
            domain = line.substr(qPos + 7, arrow - (qPos + 7));
        }
        if (!domain.empty()) {
            DnsRecordEntry dnsRec;
            dnsRec.time = entry.time;
            dnsRec.domain = domain;
            dnsRec.ips = line.substr(arrow + 4);
            dnsRec.kind = entry.tag;
            m_dnsLogs.push_front(std::move(dnsRec));
            if (m_dnsLogs.size() > 150) {
                m_dnsLogs.pop_back();
            }
        }
    }
}

void Backend::SampleThroughput() {
    std::lock_guard<std::mutex> lock(m_mutex);
    DWORD now = GetTickCount();
    DWORD elapsedMs = now - m_lastSampleTick;
    if (elapsedMs < 900) return;

    uint64_t totalUp = 0;
    uint64_t totalDown = 0;
    for (auto it = m_liveStats.begin(); it != m_liveStats.end();) {
        if (now - it->second.lastUpdateTick > 15000) {
            it = m_liveStats.erase(it);
        } else {
            totalUp += it->second.up;
            totalDown += it->second.down;
            ++it;
        }
    }

    uint64_t deltaUp = (totalUp >= m_prevTotalUp) ? (totalUp - m_prevTotalUp) : 0;
    uint64_t deltaDown = (totalDown >= m_prevTotalDown) ? (totalDown - m_prevTotalDown) : 0;
    m_prevTotalUp = totalUp;
    m_prevTotalDown = totalDown;
    m_lastSampleTick = now;

    double sec = elapsedMs / 1000.0;
    ThroughputPoint pt;
    pt.label = CurrentTimeHMS();
    pt.upBytesPerSec = (uint64_t)(deltaUp / sec);
    pt.downBytesPerSec = (uint64_t)(deltaDown / sec);
    m_throughput.push_back(std::move(pt));
    while (m_throughput.size() > 60) {
        m_throughput.pop_front();
    }
}

void Backend::TelemetryLoop() {
    char buf[2048];
    DWORD lastTickNotify = GetTickCount();

    while (m_running) {
        SOCKET statsSock = (SOCKET)m_statsSock;
        SOCKET logSock = (SOCKET)m_logSock;
        fd_set rfds;
        FD_ZERO(&rfds);
        if (statsSock != INVALID_SOCKET) FD_SET(statsSock, &rfds);
        if (logSock != INVALID_SOCKET) FD_SET(logSock, &rfds);

        timeval tv = { 0, 200000 };
        if (statsSock != INVALID_SOCKET || logSock != INVALID_SOCKET) {
            select(0, &rfds, NULL, NULL, &tv);
        } else {
            Sleep(200);
        }

        if (statsSock != INVALID_SOCKET) {
            int n = recv(statsSock, buf, sizeof(buf) - 1, 0);
            while (n > 0) {
                HandleUdpPacket(buf, n);
                n = recv(statsSock, buf, sizeof(buf) - 1, 0);
            }
        }
        if (logSock != INVALID_SOCKET) {
            int n = recv(logSock, buf, sizeof(buf) - 1, 0);
            while (n > 0) {
                HandleUdpPacket(buf, n);
                n = recv(logSock, buf, sizeof(buf) - 1, 0);
            }
        }

        DWORD now = GetTickCount();
        if (now - lastTickNotify >= 1000) {
            lastTickNotify = now;
            SampleThroughput();
            std::function<void(const std::string&, const json&)> cb;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                cb = m_notifyCb;
            }
            if (cb) {
                cb("tick", BuildDashboardState());
            }
        }
    }
}

void Backend::WatcherLoop() {
    while (m_running) {
        Sleep(500);
        std::vector<std::pair<DWORD, TargetApp>> checks;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const auto& w : m_watchedRoots) {
                for (const auto& t : m_targets) {
                    if (t.id == w.targetId && t.autoTree) {
                        checks.emplace_back(w.rootPid, t);
                        break;
                    }
                }
            }
        }
        if (checks.empty()) continue;

        for (const auto& item : checks) {
            DWORD rootPid = item.first;
            HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, rootPid);
            if (!h || WaitForSingleObject(h, 0) == WAIT_OBJECT_0) {
                if (h) CloseHandle(h);
                std::lock_guard<std::mutex> lock(m_mutex);
                m_watchedRoots.erase(
                    std::remove_if(m_watchedRoots.begin(), m_watchedRoots.end(),
                        [rootPid](const WatchedRoot& r) { return r.rootPid == rootPid; }),
                    m_watchedRoots.end());
                continue;
            }
            CloseHandle(h);

            std::vector<DWORD> tree = CollectProcessTree(rootPid);
            std::vector<DWORD> toInject;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                for (auto& w : m_watchedRoots) {
                    if (w.rootPid == rootPid) {
                        for (DWORD cpid : tree) {
                            if (w.knownPids.find(cpid) == w.knownPids.end()) {
                                w.knownPids.insert(cpid);
                                toInject.push_back(cpid);
                            }
                        }
                        break;
                    }
                }
            }

            if (!toInject.empty()) {
                std::string nodeName;
                std::string addr = ResolveActiveUpstreamAddr(item.second.nodeId, nodeName);
                ProxyLaunchConfig lcfg;
                size_t colon = addr.rfind(':');
                if (colon != std::string::npos) {
                    lcfg.proxyIp = addr.substr(0, colon);
                    lcfg.proxyPort = atoi(addr.substr(colon + 1).c_str());
                }
                lcfg.nodeName = nodeName;
                {
                    std::lock_guard<std::mutex> lock(m_mutex);
                    lcfg.dnsIp = m_dns.server;
                    lcfg.dnsPort = m_dns.port;
                    lcfg.logPort = m_logPort;
                }
                lcfg.dnsMode = item.second.dnsMode;
                lcfg.syncHandshake = item.second.syncHandshake;
                lcfg.guid = item.second.id;

                for (DWORD cpid : toInject) {
                    if (!IsPidInjected(cpid)) {
                        std::string err;
                        if (InjectProcessByPid(cpid, lcfg, err)) {
                            AppendLogLine("[Watch] Auto-injected child PID " + std::to_string(cpid) + " for " + item.second.name);
                        }
                    }
                }
            }
        }
    }
}

std::string Backend::ResolveActiveUpstreamAddr(const std::string& preferredNodeId, std::string& outName) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!preferredNodeId.empty()) {
        for (const auto& u : m_upstreams) {
            if (u.id == preferredNodeId) {
                outName = u.name;
                return u.addr;
            }
        }
    }
    for (const auto& u : m_upstreams) {
        if (u.active) {
            outName = u.name;
            return u.addr;
        }
    }
    if (!m_upstreams.empty()) {
        outName = m_upstreams.front().name;
        return m_upstreams.front().addr;
    }
    outName = "Direct";
    return "127.0.0.1:7897";
}

int Backend::TestSingleUpstream(const std::string& addr, const std::string& checkUrl) {
    size_t colon = addr.rfind(':');
    if (colon == std::string::npos) return -2;
    std::string ip = addr.substr(0, colon);
    int port = atoi(addr.substr(colon + 1).c_str());
    if (ip.empty() || port <= 0) return -2;

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -2;

    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);

    sockaddr_in sa = {};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((u_short)port);
    if (inet_pton(AF_INET, ip.c_str(), &sa.sin_addr) != 1) {
        closesocket(s);
        return -2;
    }

    ULONGLONG t0 = GetTickCount64();
    connect(s, (sockaddr*)&sa, sizeof(sa));

    fd_set wfds, efds;
    FD_ZERO(&wfds); FD_ZERO(&efds);
    FD_SET(s, &wfds); FD_SET(s, &efds);
    timeval tv = { 2, 500000 };
    int sel = select(0, NULL, &wfds, &efds, &tv);
    if (sel <= 0 || FD_ISSET(s, &efds)) {
        closesocket(s);
        return -2;
    }

    int err = 0; int errLen = sizeof(err);
    getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&err, &errLen);
    if (err != 0) {
        closesocket(s);
        return -2;
    }

    // If an HTTP check URL is configured, measure HTTP proxy RTT
    if (checkUrl.rfind("http://", 0) == 0) {
        std::string rest = checkUrl.substr(7);
        size_t slash = rest.find('/');
        std::string host = (slash == std::string::npos) ? rest : rest.substr(0, slash);
        std::string req = "GET " + checkUrl + " HTTP/1.1\r\nHost: " + host + "\r\nProxy-Connection: close\r\nConnection: close\r\n\r\n";

        // Switch back to blocking with 2.5s timeout for request/response
        u_long blk = 0;
        ioctlsocket(s, FIONBIO, &blk);
        DWORD timeoutMs = 2500;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeoutMs, sizeof(timeoutMs));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeoutMs, sizeof(timeoutMs));

        if (send(s, req.c_str(), (int)req.size(), 0) > 0) {
            char rbuf[256];
            int rn = recv(s, rbuf, sizeof(rbuf) - 1, 0);
            closesocket(s);
            if (rn > 0) {
                return (int)(GetTickCount64() - t0);
            }
            return -2;
        }
    }

    closesocket(s);
    return (int)(GetTickCount64() - t0);
}

json Backend::BuildTargetsJson() {
    auto running = EnumerateProcessesDetailed();

    // Map lowercase exe path -> list of running PIDs & injected count
    struct PathMatchInfo {
        std::vector<DWORD> pids;
        std::vector<DWORD> injectedPids;
    };
    std::map<std::string, PathMatchInfo> byPath;
    std::map<std::string, PathMatchInfo> byName;

    for (const auto& p : running) {
        if (!p.fullPath.empty()) {
            std::string lp = ToLowerAscii(WideToUtf8(p.fullPath));
            byPath[lp].pids.push_back(p.pid);
            if (p.injected) byPath[lp].injectedPids.push_back(p.pid);
        }
        std::string ln = ToLowerAscii(WideToUtf8(p.name));
        byName[ln].pids.push_back(p.pid);
        if (p.injected) byName[ln].injectedPids.push_back(p.pid);
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    json arr = json::array();
    for (const auto& t : m_targets) {
        std::string lp = ToLowerAscii(t.path);
        std::string ln = ToLowerAscii(WideToUtf8(GetFileNameFromPath(Utf8ToWide(t.path))));
        const PathMatchInfo* info = nullptr;
        auto itP = byPath.find(lp);
        if (itP != byPath.end()) info = &itP->second;
        else {
            auto itN = byName.find(ln);
            if (itN != byName.end()) info = &itN->second;
        }

        json pidsArr = json::array();
        json injArr = json::array();
        uint64_t up = 0, down = 0;
        int conns = 0;
        if (info) {
            for (DWORD pid : info->pids) pidsArr.push_back(pid);
            for (DWORD pid : info->injectedPids) {
                injArr.push_back(pid);
                auto st = m_liveStats.find(pid);
                if (st != m_liveStats.end()) {
                    up += st->second.up;
                    down += st->second.down;
                    conns += st->second.conns;
                }
            }
        }

        std::string iconUri = ExtractIconDataUri(Utf8ToWide(t.path));
        arr.push_back({
            {"id", t.id},
            {"name", t.name},
            {"path", t.path},
            {"args", t.args},
            {"nodeId", t.nodeId},
            {"dnsMode", t.dnsMode},
            {"syncHandshake", t.syncHandshake},
            {"autoTree", t.autoTree},
            {"icon", iconUri},
            {"runningPids", pidsArr},
            {"injectedPids", injArr},
            {"up", up},
            {"down", down},
            {"conns", conns}
        });
    }
    return arr;
}

json Backend::BuildProcessListJson(bool injectedOnly) {
    auto running = EnumerateProcessesDetailed();
    std::lock_guard<std::mutex> lock(m_mutex);

    json arr = json::array();
    for (const auto& p : running) {
        if (injectedOnly && !p.injected) continue;
        ProcessLiveStats st;
        auto it = m_liveStats.find(p.pid);
        if (it != m_liveStats.end()) st = it->second;

        arr.push_back({
            {"pid", p.pid},
            {"ppid", p.parentPid},
            {"name", WideToUtf8(p.name)},
            {"path", WideToUtf8(p.fullPath)},
            {"arch", p.is64Bit ? "x64" : "x86"},
            {"injected", p.injected},
            {"up", st.up},
            {"down", st.down},
            {"latency", st.latency},
            {"conns", st.conns},
            {"node", st.node},
            {"dns", st.dns},
            {"icon", p.injected ? ExtractIconDataUri(p.fullPath) : ""}
        });
    }
    return arr;
}

json Backend::BuildDashboardState() {
    auto running = EnumerateProcessesDetailed();

    uint64_t totalUp = 0, totalDown = 0;
    int totalConns = 0, injectedCount = 0;
    int latSum = 0, latCount = 0;

    json injectedProcs = json::array();
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const auto& p : running) {
            if (!p.injected) continue;
            injectedCount++;
            ProcessLiveStats st;
            auto it = m_liveStats.find(p.pid);
            if (it != m_liveStats.end()) {
                st = it->second;
                totalUp += st.up;
                totalDown += st.down;
                totalConns += st.conns;
                if (st.latency >= 0) {
                    latSum += st.latency;
                    latCount++;
                }
            }
            injectedProcs.push_back({
                {"pid", p.pid},
                {"name", WideToUtf8(p.name)},
                {"path", WideToUtf8(p.fullPath)},
                {"arch", p.is64Bit ? "x64" : "x86"},
                {"up", st.up},
                {"down", st.down},
                {"latency", st.latency},
                {"conns", st.conns},
                {"node", st.node},
                {"dns", st.dns},
                {"icon", ExtractIconDataUri(p.fullPath)}
            });
        }
    }

    json targetsJson = BuildTargetsJson();

    std::lock_guard<std::mutex> lock(m_mutex);
    json upArr = json::array();
    json activeNode = nullptr;
    for (const auto& u : m_upstreams) {
        json obj = {
            {"id", u.id},
            {"name", u.name},
            {"type", u.type},
            {"addr", u.addr},
            {"active", u.active},
            {"builtin", u.builtin},
            {"latencyMs", u.latencyMs},
            {"lastCheck", u.lastCheck}
        };
        if (u.active) activeNode = obj;
        upArr.push_back(std::move(obj));
    }

    json tpArr = json::array();
    uint64_t peakBps = 0;
    for (const auto& pt : m_throughput) {
        uint64_t tot = pt.upBytesPerSec + pt.downBytesPerSec;
        if (tot > peakBps) peakBps = tot;
        tpArr.push_back({
            {"label", pt.label},
            {"up", pt.upBytesPerSec},
            {"down", pt.downBytesPerSec},
            {"total", tot}
        });
    }

    json logsArr = json::array();
    for (const auto& l : m_logs) {
        logsArr.push_back({
            {"seq", l.seq},
            {"time", l.time},
            {"tag", l.tag},
            {"text", l.text}
        });
    }

    json dnsArr = json::array();
    for (const auto& d : m_dnsLogs) {
        dnsArr.push_back({
            {"time", d.time},
            {"domain", d.domain},
            {"ips", d.ips},
            {"kind", d.kind}
        });
    }

    json grpArr = json::array();
    for (const auto& g : m_groups) {
        grpArr.push_back({
            {"id", g.id},
            {"name", g.name},
            {"targetIds", g.targetIds}
        });
    }

    // Prune dead terminal PIDs and build live terminals snapshot
    json termArr = json::array();
    std::vector<DWORD> aliveTerms;
    for (DWORD tpid : m_terminalPids) {
        for (const auto& p : running) {
            if (p.pid == tpid) {
                aliveTerms.push_back(tpid);
                ProcessLiveStats st;
                auto it = m_liveStats.find(tpid);
                if (it != m_liveStats.end()) st = it->second;
                termArr.push_back({
                    {"pid", p.pid},
                    {"name", WideToUtf8(p.name)},
                    {"injected", p.injected},
                    {"up", st.up},
                    {"down", st.down},
                    {"conns", st.conns}
                });
                break;
            }
        }
    }
    m_terminalPids = std::move(aliveTerms);

    return {
        {"version", "1.0.0-gui"},
        {"logPort", m_logPort},
        {"dns", {
            {"enabled", m_dns.enabled},
            {"server", m_dns.server},
            {"port", m_dns.port},
            {"blockDoh", m_dns.blockDoh}
        }},
        {"settings", {
            {"checkUrl", m_settings.checkUrl},
            {"checkIntervalSec", m_settings.checkIntervalSec},
            {"logLevel", m_settings.logLevel},
            {"minimizeToTray", m_settings.minimizeToTray},
            {"strictDns", m_settings.strictDns}
        }},
        {"upstreams", upArr},
        {"activeUpstream", activeNode},
        {"targets", targetsJson},
        {"groups", grpArr},
        {"terminals", termArr},
        {"injectedProcesses", injectedProcs},
        {"summary", {
            {"injectedCount", injectedCount},
            {"totalUp", totalUp},
            {"totalDown", totalDown},
            {"totalConns", totalConns},
            {"avgLatency", latCount > 0 ? (latSum / latCount) : -1},
            {"peakBps", peakBps}
        }},
        {"throughput", tpArr},
        {"logs", logsArr},
        {"dnsLogs", dnsArr}
    };
}

json Backend::ResolveDroppedPaths(const std::vector<std::wstring>& paths) {
    json items = json::array();
    for (const auto& p : paths) {
        std::wstring ext;
        size_t dot = p.find_last_of(L'.');
        if (dot != std::wstring::npos) {
            ext = p.substr(dot);
            std::transform(ext.begin(), ext.end(), ext.begin(), ::towlower);
        }

        std::wstring finalExe = p;
        std::wstring finalArgs;
        if (ext == L".lnk") {
            ResolvedShortcut rs = ResolveWindowsShortcut(p);
            if (!rs.ok) continue;
            finalExe = rs.targetPath;
            finalArgs = rs.args;
        } else if (ext != L".exe" && ext != L".bat" && ext != L".cmd") {
            continue;
        }

        items.push_back({
            {"name", WideToUtf8(GetFileNameFromPath(finalExe))},
            {"path", WideToUtf8(finalExe)},
            {"args", WideToUtf8(finalArgs)}
        });
    }
    return items;
}

json Backend::HandleRpc(const std::string& method, const json& params) {
    if (method == "state/get") {
        return { {"ok", true}, {"data", BuildDashboardState()} };
    }

    if (method == "processes/list") {
        bool injectedOnly = params.value("injectedOnly", false);
        return { {"ok", true}, {"data", BuildProcessListJson(injectedOnly)} };
    }

    if (method == "targets/pickFile") {
        std::wstring picked = ShowOpenTargetFileDialog(m_mainHwnd);
        if (picked.empty()) {
            return { {"ok", true}, {"cancelled", true} };
        }
        json resolved = ResolveDroppedPaths({ picked });
        if (resolved.empty()) {
            return { {"ok", false}, {"error", "Unsupported file or invalid shortcut"} };
        }
        return { {"ok", true}, {"cancelled", false}, {"item", resolved[0]} };
    }

    if (method == "targets/scanApps") {
        auto scanned = ScanInstalledApps();
        std::set<std::string> existingKeys;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const auto& t : m_targets) {
                existingKeys.insert(ToLowerAscii(t.path) + "|" + ToLowerAscii(t.args));
            }
        }
        json items = json::array();
        for (const auto& app : scanned) {
            std::string key = ToLowerAscii(app.path) + "|" + ToLowerAscii(app.args);
            items.push_back({
                {"name", app.name},
                {"path", app.path},
                {"args", app.args},
                {"source", app.source},
                {"icon", app.icon},
                {"alreadyAdded", existingKeys.find(key) != existingKeys.end()}
            });
        }
        return { {"ok", true}, {"items", items} };
    }

    if (method == "targets/addBatch") {
        if (!params.contains("items") || !params["items"].is_array()) {
            return { {"ok", false}, {"error", "items array is required"} };
        }
        int addedCount = 0;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            std::set<std::string> existingKeys;
            for (const auto& t : m_targets) {
                existingKeys.insert(ToLowerAscii(t.path) + "|" + ToLowerAscii(t.args));
            }
            for (const auto& raw : params["items"]) {
                std::string path = raw.value("path", "");
                if (path.empty()) continue;
                std::string args = raw.value("args", "");
                std::string key = ToLowerAscii(path) + "|" + ToLowerAscii(args);
                if (existingKeys.find(key) != existingKeys.end()) continue;

                TargetApp app;
                app.id = GenerateShortId("app");
                app.path = path;
                app.args = args;
                app.name = raw.value("name", "");
                if (app.name.empty()) {
                    app.name = WideToUtf8(GetFileNameFromPath(Utf8ToWide(path)));
                }
                app.nodeId = raw.value("nodeId", "");
                app.dnsMode = raw.value("dnsMode", m_dns.enabled ? "dot" : "system");
                app.syncHandshake = raw.value("syncHandshake", false);
                app.autoTree = raw.value("autoTree", true);
                existingKeys.insert(key);
                m_targets.push_back(std::move(app));
                addedCount++;
            }
        }
        if (addedCount > 0) SaveConfig();
        return { {"ok", true}, {"added", addedCount}, {"state", BuildDashboardState()} };
    }

    if (method == "targets/add") {
        std::string path = params.value("path", "");
        if (path.empty()) return { {"ok", false}, {"error", "Target path is required"} };

        TargetApp app;
        app.id = GenerateShortId("app");
        app.path = path;
        app.name = params.value("name", "");
        if (app.name.empty()) {
            app.name = WideToUtf8(GetFileNameFromPath(Utf8ToWide(path)));
        }
        app.args = params.value("args", "");
        app.nodeId = params.value("nodeId", "");
        app.dnsMode = params.value("dnsMode", "dot");
        app.syncHandshake = params.value("syncHandshake", false);
        app.autoTree = params.value("autoTree", true);

        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_targets.push_back(app);
        }
        SaveConfig();

        bool launchNow = params.value("launchNow", false);
        if (launchNow) {
            return HandleRpc("targets/launch", { {"id", app.id} });
        }
        return { {"ok", true}, {"id", app.id}, {"state", BuildDashboardState()} };
    }

    if (method == "targets/update") {
        std::string id = params.value("id", "");
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto& t : m_targets) {
                if (t.id == id) {
                    if (params.contains("name")) t.name = params.value("name", t.name);
                    if (params.contains("args")) t.args = params.value("args", t.args);
                    if (params.contains("nodeId")) t.nodeId = params.value("nodeId", t.nodeId);
                    if (params.contains("dnsMode")) t.dnsMode = params.value("dnsMode", t.dnsMode);
                    if (params.contains("syncHandshake")) t.syncHandshake = params.value("syncHandshake", t.syncHandshake);
                    if (params.contains("autoTree")) t.autoTree = params.value("autoTree", t.autoTree);
                    found = true;
                    break;
                }
            }
        }
        if (!found) return { {"ok", false}, {"error", "Target not found"} };
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "targets/remove") {
        std::string id = params.value("id", "");
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_targets.erase(
                std::remove_if(m_targets.begin(), m_targets.end(),
                    [&id](const TargetApp& t) { return t.id == id; }),
                m_targets.end());
            for (auto& g : m_groups) {
                g.targetIds.erase(
                    std::remove(g.targetIds.begin(), g.targetIds.end(), id),
                    g.targetIds.end());
            }
            m_groups.erase(
                std::remove_if(m_groups.begin(), m_groups.end(),
                    [](const CardGroup& g) { return g.targetIds.empty(); }),
                m_groups.end());
        }
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "groups/create") {
        std::string name = params.value("name", "新建卡片组");
        std::vector<std::string> ids;
        if (params.contains("targetIds") && params["targetIds"].is_array()) {
            for (const auto& tid : params["targetIds"]) {
                if (tid.is_string()) ids.push_back(tid.get<std::string>());
            }
        }
        if (ids.empty()) return { {"ok", false}, {"error", "targetIds cannot be empty"} };

        std::string newId = GenerateShortId("grp");
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto& g : m_groups) {
                for (const auto& tid : ids) {
                    g.targetIds.erase(
                        std::remove(g.targetIds.begin(), g.targetIds.end(), tid),
                        g.targetIds.end());
                }
            }
            m_groups.erase(
                std::remove_if(m_groups.begin(), m_groups.end(),
                    [](const CardGroup& g) { return g.targetIds.empty(); }),
                m_groups.end());

            CardGroup grp;
            grp.id = newId;
            grp.name = name;
            grp.targetIds = std::move(ids);
            m_groups.push_back(std::move(grp));
        }
        SaveConfig();
        return { {"ok", true}, {"id", newId}, {"state", BuildDashboardState()} };
    }

    if (method == "groups/addMember") {
        std::string groupId = params.value("groupId", "");
        std::string targetId = params.value("targetId", "");
        if (groupId.empty() || targetId.empty()) {
            return { {"ok", false}, {"error", "groupId and targetId are required"} };
        }
        bool added = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto& g : m_groups) {
                g.targetIds.erase(
                    std::remove(g.targetIds.begin(), g.targetIds.end(), targetId),
                    g.targetIds.end());
            }
            for (auto& g : m_groups) {
                if (g.id == groupId) {
                    g.targetIds.push_back(targetId);
                    added = true;
                    break;
                }
            }
            m_groups.erase(
                std::remove_if(m_groups.begin(), m_groups.end(),
                    [](const CardGroup& g) { return g.targetIds.empty(); }),
                m_groups.end());
        }
        if (!added) return { {"ok", false}, {"error", "Group not found"} };
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "groups/removeMember") {
        std::string groupId = params.value("groupId", "");
        std::string targetId = params.value("targetId", "");
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto& g : m_groups) {
                if (g.id == groupId) {
                    g.targetIds.erase(
                        std::remove(g.targetIds.begin(), g.targetIds.end(), targetId),
                        g.targetIds.end());
                    break;
                }
            }
            m_groups.erase(
                std::remove_if(m_groups.begin(), m_groups.end(),
                    [](const CardGroup& g) { return g.targetIds.empty(); }),
                m_groups.end());
        }
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "groups/rename") {
        std::string id = params.value("id", "");
        std::string name = params.value("name", "");
        if (name.empty()) return { {"ok", false}, {"error", "Name is required"} };
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto& g : m_groups) {
                if (g.id == id) { g.name = name; found = true; break; }
            }
        }
        if (!found) return { {"ok", false}, {"error", "Group not found"} };
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "groups/dissolve") {
        std::string id = params.value("id", "");
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_groups.erase(
                std::remove_if(m_groups.begin(), m_groups.end(),
                    [&id](const CardGroup& g) { return g.id == id; }),
                m_groups.end());
        }
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "groups/launchAll") {
        std::string id = params.value("id", "");
        std::vector<std::string> memberIds;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const auto& g : m_groups) {
                if (g.id == id) { memberIds = g.targetIds; break; }
            }
        }
        if (memberIds.empty()) return { {"ok", false}, {"error", "Group not found or empty"} };
        int launched = 0;
        std::string lastErr;
        for (const auto& tid : memberIds) {
            json r = HandleRpc("targets/launch", { {"id", tid} });
            if (r.value("ok", false)) launched++;
            else lastErr = r.value("error", "");
        }
        return { {"ok", launched > 0}, {"launched", launched}, {"error", lastErr}, {"state", BuildDashboardState()} };
    }

    if (method == "groups/stopAll") {
        std::string id = params.value("id", "");
        std::vector<std::string> memberIds;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const auto& g : m_groups) {
                if (g.id == id) { memberIds = g.targetIds; break; }
            }
        }
        int killed = 0;
        for (const auto& tid : memberIds) {
            json r = HandleRpc("targets/stop", { {"id", tid} });
            killed += r.value("killed", 0);
        }
        return { {"ok", killed > 0}, {"killed", killed}, {"state", BuildDashboardState()} };
    }

    if (method == "terminals/stopAll") {
        std::vector<DWORD> pids;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            pids = m_terminalPids;
        }
        int killed = 0;
        std::string err;
        for (DWORD p : pids) {
            if (TerminateProcessByPid(p, err)) killed++;
        }
        return { {"ok", killed > 0}, {"killed", killed}, {"state", BuildDashboardState()} };
    }

    if (method == "targets/pinTop") {
        std::string id = params.value("id", "");
        bool moved = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (size_t i = 0; i < m_targets.size(); ++i) {
                if (m_targets[i].id == id) {
                    if (i > 0) {
                        TargetApp item = std::move(m_targets[i]);
                        m_targets.erase(m_targets.begin() + i);
                        m_targets.insert(m_targets.begin(), std::move(item));
                    }
                    moved = true;
                    break;
                }
            }
        }
        if (!moved) return { {"ok", false}, {"error", "Target not found"} };
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "diagnostics/run") {
        json checks = json::array();
        std::wstring exeDir = GetExeDirectory();

        // 1. Core binaries check
        const wchar_t* reqFiles[] = {
            L"ghost_core_x64.dll",
            L"ghost_core_x86.dll",
            L"ghost_launcher_x64.exe",
            L"ghost_launcher_x86.exe"
        };
        std::vector<std::string> missing;
        for (const wchar_t* fn : reqFiles) {
            if (GetFileAttributesW((exeDir + fn).c_str()) == INVALID_FILE_ATTRIBUTES) {
                missing.push_back(WideToUtf8(fn));
            }
        }
        std::string missingMsg;
        for (size_t i = 0; i < missing.size(); ++i) {
            if (i > 0) missingMsg += ", ";
            missingMsg += missing[i];
        }
        checks.push_back({
            {"name", "核心注入组件完整性"},
            {"ok", missing.empty()},
            {"ms", 0},
            {"detail", missing.empty() ? "x64 / x86 核心 DLL 与 Launcher 均已就绪" : ("缺失文件: " + missingMsg)}
        });

        // Resolve active upstream & DNS settings
        std::string nodeName;
        std::string addr = ResolveActiveUpstreamAddr("", nodeName);
        std::string checkUrl;
        std::string dnsServer;
        int dnsPort = 53;
        bool dnsEnabled = true;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            checkUrl = m_settings.checkUrl;
            dnsServer = m_dns.server;
            dnsPort = m_dns.port;
            dnsEnabled = m_dns.enabled;
        }

        // 2. Upstream TCP connect check
        int tcpLat = TestSingleUpstream(addr, "");
        checks.push_back({
            {"name", "上游代理 TCP 端口连通 (" + nodeName + ")"},
            {"ok", tcpLat >= 0},
            {"ms", tcpLat >= 0 ? tcpLat : 0},
            {"detail", tcpLat >= 0 ? ("已连接 " + addr) : ("无法连接 " + addr + "，请确认代理客户端已启动")}
        });

        // 3. Upstream HTTP proxy check
        int httpLat = (tcpLat >= 0) ? TestSingleUpstream(addr, checkUrl) : -2;
        checks.push_back({
            {"name", "上游 HTTP 代理转发测试"},
            {"ok", httpLat >= 0},
            {"ms", httpLat >= 0 ? httpLat : 0},
            {"detail", httpLat >= 0 ? ("通过 " + addr + " 请求检测地址成功") : ("经由 " + addr + " 请求检测地址超时或无响应")}
        });

        // 4. Proxy DNS-over-TCP tunnel check (HTTP CONNECT to dnsServer:dnsPort)
        bool dnsOk = false;
        int dnsMs = 0;
        std::string dnsDetail;
        if (!dnsEnabled) {
            dnsOk = true;
            dnsDetail = "当前配置为系统直连 DNS（未开启代理隧道解析）";
        } else if (tcpLat < 0) {
            dnsDetail = "上游代理未连通，跳过 DNS 隧道测试";
        } else {
            size_t colon = addr.rfind(':');
            std::string ip = (colon != std::string::npos) ? addr.substr(0, colon) : "";
            int port = (colon != std::string::npos) ? atoi(addr.substr(colon + 1).c_str()) : 0;
            SOCKET ds = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (ds != INVALID_SOCKET) {
                DWORD timeoutMs = 3000;
                setsockopt(ds, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeoutMs, sizeof(timeoutMs));
                setsockopt(ds, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeoutMs, sizeof(timeoutMs));
                sockaddr_in sa = {};
                sa.sin_family = AF_INET;
                sa.sin_port = htons((u_short)port);
                ULONGLONG t0 = GetTickCount64();
                if (inet_pton(AF_INET, ip.c_str(), &sa.sin_addr) == 1 &&
                    connect(ds, (sockaddr*)&sa, sizeof(sa)) == 0) {
                    std::string connectReq = "CONNECT " + dnsServer + ":" + std::to_string(dnsPort) +
                        " HTTP/1.1\r\nHost: " + dnsServer + ":" + std::to_string(dnsPort) + "\r\n\r\n";
                    send(ds, connectReq.c_str(), (int)connectReq.size(), 0);
                    char hbuf[512] = {};
                    int hn = recv(ds, hbuf, sizeof(hbuf) - 1, 0);
                    if (hn > 0 && std::string(hbuf, hn).find(" 200 ") != std::string::npos) {
                        // Send minimal TCP DNS A query for www.google.com
                        const unsigned char dnsPkt[] = {
                            0x00, 0x20, // TCP length = 32
                            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                            0x03, 'w', 'w', 'w',
                            0x06, 'g', 'o', 'o', 'g', 'l', 'e',
                            0x03, 'c', 'o', 'm', 0x00,
                            0x00, 0x01, 0x00, 0x01
                        };
                        send(ds, (const char*)dnsPkt, sizeof(dnsPkt), 0);
                        unsigned char rbuf[512] = {};
                        int rn = recv(ds, (char*)rbuf, sizeof(rbuf), 0);
                        dnsMs = (int)(GetTickCount64() - t0);
                        if (rn >= 14) {
                            int ansCount = (rbuf[8] << 8) | rbuf[9];
                            dnsOk = true;
                            dnsDetail = "通过 " + dnsServer + ":" + std::to_string(dnsPort) +
                                " 隧道解析成功（返回 " + std::to_string(ansCount) + " 条记录）";
                        } else {
                            dnsDetail = "CONNECT 已建连，但远程 DNS 无响应";
                        }
                    } else {
                        dnsDetail = "上游代理拒绝 CONNECT " + dnsServer + ":" + std::to_string(dnsPort);
                    }
                } else {
                    dnsDetail = "连接上游代理失败";
                }
                closesocket(ds);
            }
        }
        checks.push_back({
            {"name", "代理 DNS 隧道解析测试"},
            {"ok", dnsOk},
            {"ms", dnsMs},
            {"detail", dnsDetail}
        });

        return { {"ok", true}, {"checks", checks} };
    }

    if (method == "targets/launch") {
        std::string id = params.value("id", "");
        TargetApp app;
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const auto& t : m_targets) {
                if (t.id == id) { app = t; found = true; break; }
            }
        }
        if (!found) return { {"ok", false}, {"error", "Target not found"} };

        std::string nodeName;
        std::string addr = ResolveActiveUpstreamAddr(app.nodeId, nodeName);
        ProxyLaunchConfig lcfg;
        size_t colon = addr.rfind(':');
        if (colon != std::string::npos) {
            lcfg.proxyIp = addr.substr(0, colon);
            lcfg.proxyPort = atoi(addr.substr(colon + 1).c_str());
        }
        lcfg.nodeName = nodeName;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            lcfg.dnsIp = m_dns.server;
            lcfg.dnsPort = m_dns.port;
            lcfg.logPort = m_logPort;
        }
        lcfg.dnsMode = app.dnsMode;
        lcfg.syncHandshake = app.syncHandshake;
        lcfg.guid = app.id;

        DWORD pid = 0;
        std::string err;
        if (!LaunchProcessSuspendedAndInject(Utf8ToWide(app.path), Utf8ToWide(app.args), lcfg, pid, err)) {
            return { {"ok", false}, {"error", err} };
        }

        if (app.autoTree && pid > 0) {
            std::lock_guard<std::mutex> lock(m_mutex);
            WatchedRoot wr;
            wr.rootPid = pid;
            wr.targetId = app.id;
            wr.knownPids.insert(pid);
            m_watchedRoots.push_back(std::move(wr));
        }

        AppendLogLine("[Launch] Started & injected " + app.name + " (PID " + std::to_string(pid) + ") via " + nodeName);
        return { {"ok", true}, {"pid", pid}, {"state", BuildDashboardState()} };
    }

    if (method == "targets/injectRunning") {
        std::string id = params.value("id", "");
        TargetApp app;
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const auto& t : m_targets) {
                if (t.id == id) { app = t; found = true; break; }
            }
        }
        if (!found) return { {"ok", false}, {"error", "Target not found"} };

        std::string nodeName;
        std::string addr = ResolveActiveUpstreamAddr(app.nodeId, nodeName);
        ProxyLaunchConfig lcfg;
        size_t colon = addr.rfind(':');
        if (colon != std::string::npos) {
            lcfg.proxyIp = addr.substr(0, colon);
            lcfg.proxyPort = atoi(addr.substr(colon + 1).c_str());
        }
        lcfg.nodeName = nodeName;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            lcfg.dnsIp = m_dns.server;
            lcfg.dnsPort = m_dns.port;
            lcfg.logPort = m_logPort;
        }
        lcfg.dnsMode = app.dnsMode;
        lcfg.syncHandshake = app.syncHandshake;
        lcfg.guid = app.id;

        std::string targetLower = ToLowerAscii(app.path);
        std::string targetNameLower = ToLowerAscii(WideToUtf8(GetFileNameFromPath(Utf8ToWide(app.path))));
        auto procs = EnumerateProcessesDetailed();
        int count = 0;
        std::string lastErr;
        for (const auto& p : procs) {
            std::string lp = ToLowerAscii(WideToUtf8(p.fullPath));
            std::string ln = ToLowerAscii(WideToUtf8(p.name));
            if ((lp == targetLower || (!targetNameLower.empty() && ln == targetNameLower)) && !p.injected) {
                if (InjectProcessByPid(p.pid, lcfg, lastErr)) {
                    count++;
                }
            }
        }
        if (count == 0) {
            return { {"ok", false}, {"error", lastErr.empty() ? "No un-injected running instances found" : lastErr} };
        }
        return { {"ok", true}, {"count", count}, {"state", BuildDashboardState()} };
    }

    if (method == "targets/stop") {
        std::string id = params.value("id", "");
        TargetApp app;
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const auto& t : m_targets) {
                if (t.id == id) { app = t; found = true; break; }
            }
        }
        if (!found) return { {"ok", false}, {"error", "Target not found"} };

        std::string targetLower = ToLowerAscii(app.path);
        std::string targetNameLower = ToLowerAscii(WideToUtf8(GetFileNameFromPath(Utf8ToWide(app.path))));
        auto procs = EnumerateProcessesDetailed();
        int killed = 0;
        std::string err;
        for (const auto& p : procs) {
            std::string lp = ToLowerAscii(WideToUtf8(p.fullPath));
            std::string ln = ToLowerAscii(WideToUtf8(p.name));
            if (lp == targetLower || (!targetNameLower.empty() && ln == targetNameLower)) {
                if (TerminateProcessByPid(p.pid, err)) killed++;
            }
        }
        return { {"ok", killed > 0}, {"killed", killed}, {"error", err}, {"state", BuildDashboardState()} };
    }

    if (method == "processes/inject") {
        DWORD pid = params.value("pid", (DWORD)0);
        bool tree = params.value("tree", false);
        if (pid == 0) return { {"ok", false}, {"error", "Invalid PID"} };

        std::string nodeName;
        std::string addr = ResolveActiveUpstreamAddr("", nodeName);
        ProxyLaunchConfig lcfg;
        size_t colon = addr.rfind(':');
        if (colon != std::string::npos) {
            lcfg.proxyIp = addr.substr(0, colon);
            lcfg.proxyPort = atoi(addr.substr(colon + 1).c_str());
        }
        lcfg.nodeName = nodeName;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            lcfg.dnsIp = m_dns.server;
            lcfg.dnsPort = m_dns.port;
            lcfg.dnsMode = m_dns.enabled ? "dot" : "system";
            lcfg.logPort = m_logPort;
        }

        std::vector<DWORD> pids = { pid };
        if (tree) {
            auto children = CollectProcessTree(pid);
            pids.insert(pids.end(), children.begin(), children.end());
        }

        int okCount = 0;
        std::string lastErr;
        for (DWORD p : pids) {
            if (!IsPidInjected(p)) {
                if (InjectProcessByPid(p, lcfg, lastErr)) okCount++;
            } else {
                okCount++;
            }
        }
        return { {"ok", okCount > 0}, {"count", okCount}, {"error", lastErr}, {"state", BuildDashboardState()} };
    }

    if (method == "processes/eject") {
        DWORD pid = params.value("pid", (DWORD)0);
        std::string err;
        bool ok = EjectProcessByPid(pid, err);
        return { {"ok", ok}, {"error", err}, {"state", BuildDashboardState()} };
    }

    if (method == "processes/terminate") {
        DWORD pid = params.value("pid", (DWORD)0);
        std::string err;
        bool ok = TerminateProcessByPid(pid, err);
        return { {"ok", ok}, {"error", err}, {"state", BuildDashboardState()} };
    }

    if (method == "processes/openTerminal") {
        bool usePs = params.value("powershell", false);
        std::string nodeName;
        std::string addr = ResolveActiveUpstreamAddr("", nodeName);
        ProxyLaunchConfig lcfg;
        size_t colon = addr.rfind(':');
        if (colon != std::string::npos) {
            lcfg.proxyIp = addr.substr(0, colon);
            lcfg.proxyPort = atoi(addr.substr(colon + 1).c_str());
        }
        lcfg.nodeName = nodeName;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            lcfg.dnsIp = m_dns.server;
            lcfg.dnsPort = m_dns.port;
            lcfg.dnsMode = m_dns.enabled ? "dot" : "system";
            lcfg.logPort = m_logPort;
        }
        DWORD pid = 0;
        std::string err;
        bool ok = LaunchProxyTerminal(usePs, lcfg, pid, err);
        if (ok) {
            if (pid > 0) {
                std::lock_guard<std::mutex> lock(m_mutex);
                m_terminalPids.push_back(pid);
            }
            AppendLogLine(std::string("[Terminal] Opened proxy ") + (usePs ? "PowerShell" : "CMD") + " (PID " + std::to_string(pid) + ")");
        }
        return { {"ok", ok}, {"pid", pid}, {"error", err}, {"state", BuildDashboardState()} };
    }

    if (method == "upstream/add") {
        std::string name = params.value("name", "");
        std::string addr = params.value("addr", "");
        std::string type = params.value("type", "HTTP");
        if (name.empty() || addr.empty()) {
            return { {"ok", false}, {"error", "Name and address are required"} };
        }
        UpstreamNode node;
        node.id = GenerateShortId("node");
        node.name = name;
        node.addr = addr;
        node.type = type;
        node.active = params.value("active", false);
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (node.active) {
                for (auto& u : m_upstreams) u.active = false;
            }
            m_upstreams.push_back(std::move(node));
        }
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "upstream/update") {
        std::string id = params.value("id", "");
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto& u : m_upstreams) {
                if (u.id == id) {
                    if (params.contains("name")) u.name = params.value("name", u.name);
                    if (params.contains("addr")) u.addr = params.value("addr", u.addr);
                    if (params.contains("type")) u.type = params.value("type", u.type);
                    found = true;
                    break;
                }
            }
        }
        if (!found) return { {"ok", false}, {"error", "Upstream node not found"} };
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "upstream/remove") {
        std::string id = params.value("id", "");
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            bool wasActive = false;
            for (const auto& u : m_upstreams) {
                if (u.id == id) wasActive = u.active;
            }
            m_upstreams.erase(
                std::remove_if(m_upstreams.begin(), m_upstreams.end(),
                    [&id](const UpstreamNode& u) { return u.id == id; }),
                m_upstreams.end());
            if (wasActive && !m_upstreams.empty()) {
                m_upstreams.front().active = true;
            }
        }
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "upstream/use") {
        std::string id = params.value("id", "");
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto& u : m_upstreams) {
                if (u.id == id) {
                    u.active = true;
                    found = true;
                } else {
                    u.active = false;
                }
            }
        }
        if (!found) return { {"ok", false}, {"error", "Upstream node not found"} };
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "upstream/test" || method == "upstream/testAll") {
        std::string targetId = params.value("id", "");
        std::vector<std::pair<std::string, std::string>> toTest;
        std::string checkUrl;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            checkUrl = m_settings.checkUrl;
            for (const auto& u : m_upstreams) {
                if (method == "upstream/testAll" || u.id == targetId) {
                    toTest.emplace_back(u.id, u.addr);
                }
            }
        }

        for (const auto& item : toTest) {
            int lat = TestSingleUpstream(item.second, checkUrl);
            std::string ts = CurrentTimeHMS();
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto& u : m_upstreams) {
                if (u.id == item.first) {
                    u.latencyMs = lat;
                    u.lastCheck = ts;
                    break;
                }
            }
        }
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "dns/update") {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (params.contains("enabled")) m_dns.enabled = params.value("enabled", m_dns.enabled);
            if (params.contains("server")) m_dns.server = params.value("server", m_dns.server);
            if (params.contains("port")) m_dns.port = params.value("port", m_dns.port);
            if (params.contains("blockDoh")) m_dns.blockDoh = params.value("blockDoh", m_dns.blockDoh);
        }
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "dns/clearLogs") {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_dnsLogs.clear();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "settings/update") {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (params.contains("checkUrl")) m_settings.checkUrl = params.value("checkUrl", m_settings.checkUrl);
            if (params.contains("checkIntervalSec")) m_settings.checkIntervalSec = params.value("checkIntervalSec", m_settings.checkIntervalSec);
            if (params.contains("logLevel")) m_settings.logLevel = params.value("logLevel", m_settings.logLevel);
            if (params.contains("minimizeToTray")) m_settings.minimizeToTray = params.value("minimizeToTray", m_settings.minimizeToTray);
            if (params.contains("strictDns")) {
                m_settings.strictDns = params.value("strictDns", m_settings.strictDns);
                m_dns.enabled = m_settings.strictDns;
            }
        }
        SaveConfig();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    if (method == "logs/clear") {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_logs.clear();
        return { {"ok", true}, {"state", BuildDashboardState()} };
    }

    return { {"ok", false}, {"error", "Unknown RPC method: " + method} };
}
