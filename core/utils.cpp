#include "globals.h"

// --- IP-Domain Mapping ---
// C-12(c): bounded with oldest-first eviction. The mapping feeds the CONNECT /
// SOCKS5 target host (domain-based routing on the proxy side), so it must not
// be dropped wholesale. A shared CDN IP still maps to whichever domain resolved
// to it most recently. All three containers are guarded by g_IpMapMutex.
static const size_t kMaxIpDomainMappings = 16384;
static std::unordered_map<DWORD, unsigned long long> s_IpMapSeq;
static std::deque<std::pair<DWORD, unsigned long long>> s_IpMapOrder;
static unsigned long long s_IpMapNextSeq = 0;

void RecordIpDomainMapping(DWORD net_ip, const std::string& domain) {
    if (domain.empty()) return;
    std::lock_guard<std::mutex> lock(g_IpMapMutex);
    unsigned long long seq = ++s_IpMapNextSeq;
    g_IpToDomainMap[net_ip] = domain;
    s_IpMapSeq[net_ip] = seq;
    s_IpMapOrder.emplace_back(net_ip, seq);

    // Evict oldest live entries; skip queue items superseded by a later write.
    while (g_IpToDomainMap.size() > kMaxIpDomainMappings && !s_IpMapOrder.empty()) {
        auto front = s_IpMapOrder.front();
        s_IpMapOrder.pop_front();
        auto it = s_IpMapSeq.find(front.first);
        if (it != s_IpMapSeq.end() && it->second == front.second) {
            s_IpMapSeq.erase(it);
            g_IpToDomainMap.erase(front.first);
        }
    }
    // Re-recording the same IPs leaves stale queue items; compact occasionally.
    if (s_IpMapOrder.size() > kMaxIpDomainMappings * 2) {
        std::deque<std::pair<DWORD, unsigned long long>> live;
        for (const auto& item : s_IpMapOrder) {
            auto it = s_IpMapSeq.find(item.first);
            if (it != s_IpMapSeq.end() && it->second == item.second) live.push_back(item);
        }
        s_IpMapOrder.swap(live);
    }
}

bool GetDomainByRealIp(DWORD net_ip, std::string& domain) {
    std::lock_guard<std::mutex> lock(g_IpMapMutex);
    auto it = g_IpToDomainMap.find(net_ip);
    if (it != g_IpToDomainMap.end()) {
        domain = it->second;
        return true;
    }
    return false;
}

// --- UDP Log Pipeline ---
SOCKET g_LogSocket  = INVALID_SOCKET;
DWORD  g_InjectTick = 0;
int    g_LogPort    = 0;

static CRITICAL_SECTION s_LogLock;
static bool s_LogLockInit = false;

void InitLogging() {
    if (g_LogPort <= 0) return;
    InitializeCriticalSection(&s_LogLock);
    s_LogLockInit = true;

    g_LogSocket = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (g_LogSocket == INVALID_SOCKET) return;

    // Non-blocking so a full kernel buffer never stalls a hook
    u_long mode = 1;
    ioctlsocket(g_LogSocket, FIONBIO, &mode);

    // Connected UDP — use send() instead of sendto()
    sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    addr.sin_port = htons((u_short)g_LogPort);
    connect(g_LogSocket, (sockaddr*)&addr, sizeof(addr));
}

void NetLog(const char* format, ...) {
    if (g_LogSocket == INVALID_SOCKET || !s_LogLockInit) return;

    // Relative timestamp since injection
    DWORD elapsed = GetTickCount() - g_InjectTick;
    unsigned int sec  = elapsed / 1000;
    unsigned int msec = elapsed % 1000;

    // Format the message body first
    // C-03: vsprintf_s invokes the invalid-parameter handler (which terminates the
    // host process under the static CRT) when the output does not fit. Truncate.
    char body[1024];
    va_list args;
    va_start(args, format);
    if (_vsnprintf_s(body, sizeof(body), _TRUNCATE, format, args) < 0) {
        body[sizeof(body) - 1] = '\0';
    }
    va_end(args);

    // Extract TAG from the formatted body: first [...] token
    const char* tagStart = NULL;
    int tagLen = 0;
    const char* afterTag = body;
    if (body[0] == '[') {
        tagStart = body;
        const char* p = body + 1;
        while (*p && *p != ']') p++;
        if (*p == ']') {
            tagLen = (int)(p - tagStart + 1);
            afterTag = p + 1;
            while (*afterTag == ' ' || *afterTag == ':') afterTag++;
        }
    }

    // Assemble packet: "[REL_TS] [PID:TID] TAG message"
    char pkt[1400];
    int pktLen;
    if (tagStart && tagLen > 0) {
        pktLen = _snprintf_s(pkt, sizeof(pkt), _TRUNCATE,
            "[%03u.%03u] [%lu:%lu] %.*s %s",
            sec, msec,
            GetCurrentProcessId(), GetCurrentThreadId(),
            tagLen, tagStart, afterTag);
    } else {
        pktLen = _snprintf_s(pkt, sizeof(pkt), _TRUNCATE,
            "[%03u.%03u] [%lu:%lu] [LOG] %s",
            sec, msec,
            GetCurrentProcessId(), GetCurrentThreadId(),
            body);
    }

    // Best-effort non-blocking send (_snprintf_s returns -1 on truncation)
    if (pktLen < 0) pktLen = (int)strlen(pkt);
    if (pktLen > 0 && pktLen < (int)sizeof(pkt)) {
        EnterCriticalSection(&s_LogLock);
        send(g_LogSocket, pkt, pktLen, 0);
        LeaveCriticalSection(&s_LogLock);
    }
}

// --- GetParentProcessId: enumerates the parent PID via NtQueryInformationProcess ---
DWORD GetParentProcessId() {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    if (!h) return 0;

    typedef long NTSTATUS;
    typedef struct _PROCESS_BASIC_INFORMATION {
        NTSTATUS ExitStatus;
        void* PebBaseAddress;
        ULONG_PTR AffinityMask;
        long BasePriority;
        ULONG_PTR UniqueProcessId;
        ULONG_PTR InheritedFromUniqueProcessId;
    } PROCESS_BASIC_INFORMATION;

    typedef NTSTATUS(NTAPI* pNtQueryInformationProcess)(HANDLE, int, void*, ULONG, PULONG);
    static pNtQueryInformationProcess NtQueryInfo = (pNtQueryInformationProcess)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");

    DWORD pPid = 0;
    if (NtQueryInfo) {
        PROCESS_BASIC_INFORMATION pbi;
        if (NtQueryInfo(h, 0, &pbi, sizeof(pbi), NULL) >= 0) {
            pPid = (DWORD)pbi.InheritedFromUniqueProcessId;
        }
    }
    CloseHandle(h);
    return pPid;
}

// --- SyncSend: blocking send over a possibly non-blocking socket ---
// --- ConnectWithTimeout: blocking-socket connect bounded by timeoutMs (C-11) ---
// Uses real_connect so it never re-enters the connect hooks. The socket is
// returned to blocking mode on success.
bool ConnectWithTimeout(SOCKET s, const sockaddr* addr, int addrLen, DWORD timeoutMs) {
    if (!real_connect || s == INVALID_SOCKET || !addr) return false;
    u_long nb = 1;
    if (ioctlsocket(s, FIONBIO, &nb) != 0) return false;
    bool ok = false;
    if (real_connect(s, addr, addrLen) == 0) {
        ok = true;
    } else if (WSAGetLastError() == WSAEWOULDBLOCK) {
        fd_set wfds, efds;
        FD_ZERO(&wfds); FD_SET(s, &wfds);
        FD_ZERO(&efds); FD_SET(s, &efds);
        timeval tv;
        tv.tv_sec = (long)(timeoutMs / 1000);
        tv.tv_usec = (long)((timeoutMs % 1000) * 1000);
        if (select(0, NULL, &wfds, &efds, &tv) > 0 && FD_ISSET(s, &wfds)) {
            int soErr = 0;
            int optLen = sizeof(soErr);
            ok = getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&soErr, &optLen) == 0 && soErr == 0;
        }
    }
    nb = 0;
    if (ioctlsocket(s, FIONBIO, &nb) != 0) ok = false;
    return ok;
}

bool SyncSend(SOCKET s, const char* buf, int len) {
    int sent = 0;
    while (sent < len) {
        int n = real_send(s, buf + sent, len - sent, 0);
        if (n > 0)
            sent += n;
        else if (n == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set wfds;
            FD_ZERO(&wfds);
            FD_SET(s, &wfds);
            timeval tv = { 5, 0 };
            if (select(0, NULL, &wfds, NULL, &tv) <= 0)
                return false;
        }
        else
            return false;
    }
    return true;
}

// --- SyncRecvResponse: reads HTTP response line-by-line ---
bool SyncRecvResponse(SOCKET s, std::string& resp) {
    char c;
    while (resp.find("\x0d\x0a\x0d\x0a") == std::string::npos) {
        // Read 1 byte at a time to avoid consuming application data (like SSH banners)
        // that follow immediately after the HTTP response.
        int n = real_recv(s, &c, 1, 0);
        if (n > 0) {
            resp += c;
        }
        else if (n == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(s, &rfds);
            timeval tv = { 5, 0 };
            if (select(0, &rfds, NULL, NULL, &tv) <= 0) {
                return false;
            }
        }
        else {
            return false;
        }
        if (resp.size() > 2048) return false;
    }
    return true;
}

// --- IsKnownDoHServer: blocks known DoH endpoints to force DNS-over-TCP ---
bool IsKnownDoHServer(const char* ip, int port) {
    // C-17: only DoH (443) / DoT (853) are encrypted-DNS channels; plain
    // TCP DNS (53) to the same resolvers must stay reachable.
    if (!ip || (port != 443 && port != 853)) return false;
    if (strcmp(ip, "8.8.8.8") == 0) return true;
    if (strcmp(ip, "8.8.4.4") == 0) return true;
    if (strcmp(ip, "1.1.1.1") == 0) return true;
    if (strcmp(ip, "1.0.0.1") == 0) return true;
    if (strcmp(ip, "2001:4860:4860::8888") == 0) return true;
    if (strcmp(ip, "2001:4860:4860::8844") == 0) return true;
    if (strcmp(ip, "2606:4700:4700::1111") == 0) return true;
    if (strcmp(ip, "2606:4700:4700::1001") == 0) return true;
    return false;
}

// --- GetDnsName: DNS name decompression ---
std::string GetDnsName(const char* buf, int& offset, int total_len) {
    std::string name = "";
    int pos = offset;
    int jumps = 0;
    int first_jump = -1;
    while (pos < total_len) {
        unsigned char len = (unsigned char)buf[pos++];
        if (len == 0)
            break;
        if ((len & 0xC0) == 0xC0) {
            if (pos >= total_len)
                break;
            if (first_jump == -1)
                first_jump = pos + 1;
            pos = ((len & 0x3F) << 8) | (unsigned char)buf[pos];
            if (++jumps > 10)
                break;
            continue;
        }
        if (pos + len > total_len)
            break;
        for (int i = 0; i < len; i++)
            name += buf[pos++];
        name += ".";
    }
    offset = (first_jump != -1) ? first_jump : pos;
    return name;
}

// ParseDnsResponse: bounds-checked walk over a DNS message.
// Every read is validated against len. Records parsed before a malformed
// section are kept in the outputs; the return value is false when the message
// is truncated or malformed (or shorter than the 12-byte header).
bool ParseDnsResponse(const char* buf, int len, std::string* firstQuestion,
    std::vector<DWORD>* aRecords, std::vector<std::string>* aaaaRecords) {
    if (!buf || len < 12) return false;
    const unsigned char* u = (const unsigned char*)buf;
    int qdCount = (u[4] << 8) | u[5];
    int anCount = (u[6] << 8) | u[7];
    int off = 12;
    for (int i = 0; i < qdCount; ++i) {
        if (off >= len) return false;
        std::string d = GetDnsName(buf, off, len);
        if (off < 0 || off + 4 > len) return false; // QTYPE + QCLASS
        if (i == 0 && firstQuestion) *firstQuestion = d;
        off += 4;
    }
    for (int i = 0; i < anCount; ++i) {
        if (off >= len) return false;
        GetDnsName(buf, off, len);
        if (off < 0 || off + 10 > len) return false; // TYPE CLASS TTL RDLENGTH
        int type = (u[off] << 8) | u[off + 1];
        int dlen = (u[off + 8] << 8) | u[off + 9];
        off += 10;
        if (off + dlen > len) return false;
        if (type == 1 && dlen == 4 && aRecords) {
            DWORD ip;
            memcpy(&ip, u + off, 4);
            aRecords->push_back(ip);
        } else if (type == 28 && dlen == 16 && aaaaRecords) {
            char ip6[INET6_ADDRSTRLEN] = { 0 };
            if (inet_ntop(AF_INET6, (void*)(u + off), ip6, sizeof(ip6))) aaaaRecords->push_back(ip6);
        }
        off += dlen;
    }
    return true;
}

// --- Traffic Stats ---
std::atomic<uint64_t> g_sentBytes{ 0 };
std::atomic<uint64_t> g_recvBytes{ 0 };
std::atomic<int> g_lastLatency{ -1 };
std::atomic<int> g_activeConns{ 0 };
SOCKET g_StatsSocket = INVALID_SOCKET;
std::mutex g_StatsMutex;

// StatsThread: periodic UDP stats report to CLI monitor on 127.0.0.1:45002
DWORD WINAPI StatsThread(LPVOID) {
    // Give init a moment to finish
    Sleep(500);

    // Create connected UDP socket to the well-known stats port
    g_StatsSocket = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (g_StatsSocket != INVALID_SOCKET) {
        u_long mode = 1;
        ioctlsocket(g_StatsSocket, FIONBIO, &mode);

        sockaddr_in addr = {};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = inet_addr("127.0.0.1");
        int statsPort = 45002;
        char buf[16];
        if (GetEnvironmentVariableA("GHOST_STATS_PORT", buf, sizeof(buf)))
            statsPort = atoi(buf);
        addr.sin_port = htons((u_short)statsPort);
        connect(g_StatsSocket, (sockaddr*)&addr, sizeof(addr));
    }

    while (true) {
        if (!g_Initialized || !g_HooksActive) { Sleep(500); continue; }

        uint64_t up = g_sentBytes.load();
        uint64_t down = g_recvBytes.load();

        char stats[1024];
        std::string nodeName;
        std::string dnsMode;
        {
            std::lock_guard<std::mutex> lock(g_ConfigMutex);
            nodeName = g_Config.NodeName;
            dnsMode = g_Config.DnsMode;
        }

        // C-03: node name is user-controlled; truncate instead of terminating.
        int len = _snprintf_s(stats, sizeof(stats), _TRUNCATE,
            "[stats] guid:%s|pid:%d|ppid:%d|up:%llu|down:%llu|lat:%d|conns:%d|node:%s|dns:%s|blocked:%d",
            g_CurrentGuid, GetCurrentProcessId(), GetParentProcessId(),
            up, down, g_lastLatency.load(), g_activeConns.load(),
            nodeName.c_str(), dnsMode.c_str(), 0);
        if (len < 0) len = (int)strlen(stats);

        {
            std::lock_guard<std::mutex> lock(g_StatsMutex);
            if (g_StatsSocket != INVALID_SOCKET) {
                send(g_StatsSocket, stats, len, 0);
            }
            // Also send via log socket if available (for inject command's log listener)
            if (g_LogSocket != INVALID_SOCKET) {
                send(g_LogSocket, stats, len, 0);
            }
        }

        Sleep(2000);
    }
    return 0;
}

// --- Global variable definitions ---
std::unordered_map<DWORD, std::string> g_IpToDomainMap;
std::mutex g_IpMapMutex;
