#include "globals.h"

// --- Per-socket proxy connection state ---
std::unordered_map<SOCKET, std::shared_ptr<ProxyConnEntry>> g_ProxyConnStates;
std::mutex g_ProxyStateMutex;

// Sockets whose per-datagram QUIC rejection was already logged (cleared on close)
static std::unordered_set<SOCKET> g_QuicLoggedSockets;

// --- ScopedSocketIoTimeout: bound blocking I/O during a handshake ---
// On a blocking socket real_send/real_recv never return WSAEWOULDBLOCK, so the
// select() timeouts in SyncSend/SyncRecv* never apply and an unresponsive proxy
// would hang the caller forever. Temporarily cap SO_RCVTIMEO/SO_SNDTIMEO and
// restore the application's values afterwards. A shorter app timeout is kept.
// (Non-blocking sockets ignore these options and keep using select().)
struct ScopedSocketIoTimeout {
    SOCKET s;
    DWORD oldRcv = 0, oldSnd = 0;
    bool restoreRcv = false, restoreSnd = false;
    ScopedSocketIoTimeout(SOCKET sock, DWORD ms) : s(sock) {
        int len = sizeof(DWORD);
        if (getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&oldRcv, &len) == 0 &&
            (oldRcv == 0 || oldRcv > ms)) {
            restoreRcv = setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&ms, sizeof(ms)) == 0;
        }
        len = sizeof(DWORD);
        if (getsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (char*)&oldSnd, &len) == 0 &&
            (oldSnd == 0 || oldSnd > ms)) {
            restoreSnd = setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&ms, sizeof(ms)) == 0;
        }
    }
    ~ScopedSocketIoTimeout() {
        int savedErr = WSAGetLastError();
        if (restoreRcv) setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&oldRcv, sizeof(oldRcv));
        if (restoreSnd) setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&oldSnd, sizeof(oldSnd));
        WSASetLastError(savedErr);
    }
    ScopedSocketIoTimeout(const ScopedSocketIoTimeout&) = delete;
    ScopedSocketIoTimeout& operator=(const ScopedSocketIoTimeout&) = delete;
};

static const DWORD kHandshakeIoTimeoutMs = 5000;

static bool SyncRecvExact(SOCKET s, char* out, int len) {
    int got = 0;
    while (got < len) {
        int n = real_recv(s, out + got, len - got, 0);
        if (n > 0) {
            got += n;
        } else if (n == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(s, &rfds);
            timeval tv = { 5, 0 };
            if (select(0, &rfds, NULL, NULL, &tv) <= 0) return false;
        } else {
            return false;
        }
    }
    return true;
}

static std::string Base64EncodeCore(const std::string& in) {
    static const char kTbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((in.size() + 2) / 3) * 4);
    for (size_t i = 0; i < in.size(); i += 3) {
        unsigned int b = ((unsigned char)in[i]) << 16;
        if (i + 1 < in.size()) b |= ((unsigned char)in[i + 1]) << 8;
        if (i + 2 < in.size()) b |= ((unsigned char)in[i + 2]);
        out.push_back(kTbl[(b >> 18) & 0x3F]);
        out.push_back(kTbl[(b >> 12) & 0x3F]);
        out.push_back((i + 1 < in.size()) ? kTbl[(b >> 6) & 0x3F] : '=');
        out.push_back((i + 2 < in.size()) ? kTbl[b & 0x3F] : '=');
    }
    return out;
}

static bool IsSocks5Type(const std::string& t) {
    if (t.size() != 6) return false;
    return _stricmp(t.c_str(), "SOCKS5") == 0;
}

// --- PerformSocks5Connect: RFC 1928 + RFC 1929 SOCKS5 handshake ---
static bool PerformSocks5Connect(
    SOCKET s,
    const char* ip_str,
    int port,
    const std::string& domain,
    const std::string& proxyIP,
    int proxyPort,
    const std::string& user,
    const std::string& pass) {
    const char* final_host = (!domain.empty()) ? domain.c_str() : ip_str;
    bool hasAuth = (!user.empty() || !pass.empty());

    NetLog("[Proxy] SOCKS5 Greeting: %s:%d (via %s:%d, auth=%s)",
        final_host, port, proxyIP.c_str(), proxyPort, hasAuth ? "userpass" : "none");

    // 1. Greeting
    char greet[4];
    int greetLen = 0;
    if (hasAuth) {
        greet[0] = 0x05; greet[1] = 0x02; greet[2] = 0x00; greet[3] = 0x02;
        greetLen = 4;
    } else {
        greet[0] = 0x05; greet[1] = 0x01; greet[2] = 0x00;
        greetLen = 3;
    }
    if (!SyncSend(s, greet, greetLen)) {
        NetLog("[Proxy] SOCKS5 failed to send greeting (%d)", WSAGetLastError());
        return false;
    }

    unsigned char choice[2] = {};
    if (!SyncRecvExact(s, (char*)choice, 2) || choice[0] != 0x05) {
        NetLog("[Proxy] SOCKS5 invalid greeting response");
        return false;
    }

    if (choice[1] == 0x02) {
        if (!hasAuth || user.size() > 255 || pass.size() > 255) {
            NetLog("[Proxy] SOCKS5 auth required or credential too long");
            return false;
        }
        std::vector<char> authReq;
        authReq.reserve(3 + user.size() + pass.size());
        authReq.push_back(0x01);
        authReq.push_back((char)(unsigned char)user.size());
        authReq.insert(authReq.end(), user.begin(), user.end());
        authReq.push_back((char)(unsigned char)pass.size());
        authReq.insert(authReq.end(), pass.begin(), pass.end());
        if (!SyncSend(s, authReq.data(), (int)authReq.size())) {
            NetLog("[Proxy] SOCKS5 failed to send RFC 1929 auth");
            return false;
        }
        unsigned char authResp[2] = {};
        if (!SyncRecvExact(s, (char*)authResp, 2) || authResp[1] != 0x00) {
            NetLog("[Proxy] SOCKS5 authentication failed (status=%u)", (unsigned)authResp[1]);
            return false;
        }
    } else if (choice[1] != 0x00) {
        NetLog("[Proxy] SOCKS5 no acceptable auth method (method=0x%02X)", (unsigned)choice[1]);
        return false;
    }

    // 2. CONNECT request
    std::vector<char> req;
    req.push_back(0x05); // VER
    req.push_back(0x01); // CMD = CONNECT
    req.push_back(0x00); // RSV

    struct in_addr addr4 = {};
    struct in6_addr addr6 = {};
    if (!domain.empty() && domain.size() <= 255) {
        req.push_back(0x03); // DOMAINNAME
        req.push_back((char)(unsigned char)domain.size());
        req.insert(req.end(), domain.begin(), domain.end());
    } else if (inet_pton(AF_INET, final_host, &addr4) == 1) {
        req.push_back(0x01); // IPv4
        const char* p4 = (const char*)&addr4;
        req.insert(req.end(), p4, p4 + 4);
    } else if (inet_pton(AF_INET6, final_host, &addr6) == 1) {
        req.push_back(0x04); // IPv6
        const char* p6 = (const char*)&addr6;
        req.insert(req.end(), p6, p6 + 16);
    } else {
        size_t hostLen = strlen(final_host);
        if (hostLen == 0 || hostLen > 255) return false;
        req.push_back(0x03);
        req.push_back((char)(unsigned char)hostLen);
        req.insert(req.end(), final_host, final_host + hostLen);
    }

    unsigned short netPort = htons((unsigned short)port);
    const char* pp = (const char*)&netPort;
    req.push_back(pp[0]);
    req.push_back(pp[1]);

    if (!SyncSend(s, req.data(), (int)req.size())) {
        NetLog("[Proxy] SOCKS5 failed to send CONNECT request");
        return false;
    }

    unsigned char hdr[4] = {};
    if (!SyncRecvExact(s, (char*)hdr, 4) || hdr[0] != 0x05) {
        NetLog("[Proxy] SOCKS5 invalid CONNECT reply header");
        return false;
    }

    // Drain BND.ADDR + BND.PORT before returning or reporting
    int drainLen = 0;
    if (hdr[3] == 0x01) {
        drainLen = 4 + 2;
    } else if (hdr[3] == 0x04) {
        drainLen = 16 + 2;
    } else if (hdr[3] == 0x03) {
        unsigned char dlen = 0;
        if (!SyncRecvExact(s, (char*)&dlen, 1)) return false;
        drainLen = (int)dlen + 2;
    } else {
        NetLog("[Proxy] SOCKS5 unknown ATYP=0x%02X", (unsigned)hdr[3]);
        return false;
    }
    if (drainLen > 0) {
        std::vector<char> trash(drainLen);
        if (!SyncRecvExact(s, trash.data(), drainLen)) return false;
    }

    if (hdr[1] != 0x00) {
        NetLog("[Proxy] SOCKS5 CONNECT failed (REP=0x%02X) for %s:%d", (unsigned)hdr[1], final_host, port);
        return false;
    }
    return true;
}

// --- PerformHttpConnect: HTTP CONNECT or SOCKS5 tunnel through proxy ---
bool PerformHttpConnect(SOCKET s, const char* ip_str, int port, int family, const std::string& domain) {
    ScopedSocketIoTimeout ioTimeout(s, kHandshakeIoTimeoutMs); // C-08
    std::string proxyType;
    std::string proxyIP;
    int proxyPort;
    std::string proxyUser;
    std::string proxyPass;
    std::string dnsIP;
    int dnsPort;
    {
        std::lock_guard<std::mutex> lock(g_ConfigMutex);
        proxyType = g_Config.ProxyType;
        proxyIP = g_Config.ProxyIP;
        proxyPort = g_Config.ProxyPort;
        proxyUser = g_Config.ProxyUser;
        proxyPass = g_Config.ProxyPass;
        dnsIP = g_Config.DnsIP;
        dnsPort = g_Config.DnsPort;
    }

    const char* targetHost = (!domain.empty()) ? domain.c_str() : ((port == 53 || port == dnsPort) ? dnsIP.c_str() : ip_str);
    std::string targetDomain = (!domain.empty()) ? domain : "";

    if (IsSocks5Type(proxyType)) {
        return PerformSocks5Connect(s, targetHost, port, targetDomain, proxyIP, proxyPort, proxyUser, proxyPass);
    }

    // Auto-detect if brackets are needed (IPv6 literals only)
    bool use_brackets = (strchr(targetHost, ':') != NULL);
    std::string authHeader;
    if (!proxyUser.empty() || !proxyPass.empty()) {
        authHeader = "Proxy-Authorization: Basic " + Base64EncodeCore(proxyUser + ":" + proxyPass) + "\x0d\x0a";
    }

    std::string hostPort = use_brackets
        ? ("[" + std::string(targetHost) + "]:" + std::to_string(port))
        : (std::string(targetHost) + ":" + std::to_string(port));
    std::string reqStr = "CONNECT " + hostPort + " HTTP/1.1\x0d\x0a"
        "Host: " + hostPort + "\x0d\x0a"
        "Proxy-Connection: Keep-Alive\x0d\x0a"
        "User-Agent: GhostProxifier/1.0\x0d\x0a" +
        authHeader + "\x0d\x0a";

    NetLog("[Proxy] Handshake Request: %s:%d (via %s:%d)", targetHost, port, proxyIP.c_str(), proxyPort);

    NetLog("[Proxy] Sending CONNECT %s:%d", targetHost, port);
    if (!SyncSend(s, reqStr.data(), (int)reqStr.size())) {
        NetLog("[Proxy] Failed to send CONNECT request to proxy (%d)", WSAGetLastError());
        return false;
    }

    std::string response;
    if (!SyncRecvResponse(s, response)) {
        NetLog("[Proxy] Failed to receive CONNECT response from proxy");
        return false;
    }

    if (response.find(" 200 ") != std::string::npos) {
        return true;
    }

    std::string err_line = response.substr(0, response.find("\r\n"));
    NetLog("[Proxy] CONNECT failed: %s", err_line.c_str());
    return false;
}

// --- Proxy socket state helpers ---

// True only for a socket whose connection is currently actively managed by
// Ghost (redirected connect, handshake in progress, or tunnel established).
// Blocked sockets are excluded so a reconnect attempt on a reused handle can
// proceed like a fresh connect.
bool HasActiveTrackedProxySocket(SOCKET s) {
    std::lock_guard<std::mutex> lock(g_ProxyStateMutex);
    auto it = g_ProxyConnStates.find(s);
    if (it == g_ProxyConnStates.end()) return false;
    ProxyConnState st = it->second->state;
    return st == ProxyConnState::Pending ||
           st == ProxyConnState::Handshaking ||
           st == ProxyConnState::Proxied;
}

// Register a fresh Pending entry for a socket whose connect was redirected to
// the upstream proxy. Replaces any stale entry from an older handle generation.
void RegisterPendingProxy(SOCKET s, PendingProxy&& pp) {
    std::lock_guard<std::mutex> lock(g_ProxyStateMutex);
    auto it = g_ProxyConnStates.find(s);
    if (it != g_ProxyConnStates.end()) {
        auto old = it->second;
        if (old->state == ProxyConnState::Proxied) g_activeConns--;
        old->state = ProxyConnState::Closed;
        old->pending = PendingProxy{};
        old->cv.notify_all();
    }
    auto entry = std::make_shared<ProxyConnEntry>();
    entry->state = ProxyConnState::Pending;
    entry->pending = std::move(pp);
    g_ProxyConnStates[s] = std::move(entry);
}

// Mark a socket as intentionally not proxied (Direct node, connection to the
// proxy itself, or an inbound accepted connection). The I/O gate then passes
// its traffic through instead of classifying it as a pre-existing bypass.
// Replaces any stale entry from an older handle generation.
void RegisterDirectSocket(SOCKET s) {
    std::lock_guard<std::mutex> lock(g_ProxyStateMutex);
    auto it = g_ProxyConnStates.find(s);
    if (it != g_ProxyConnStates.end()) {
        auto old = it->second;
        if (old->state == ProxyConnState::Direct) return;
        if (old->state == ProxyConnState::Proxied) g_activeConns--;
        old->state = ProxyConnState::Closed;
        old->pending = PendingProxy{};
        old->cv.notify_all();
    }
    auto entry = std::make_shared<ProxyConnEntry>();
    entry->state = ProxyConnState::Direct;
    g_ProxyConnStates[s] = std::move(entry);
}

// Undo RegisterDirectSocket when the direct connect failed synchronously.
void RemoveDirectSocketOnConnectFailure(SOCKET s) {
    std::lock_guard<std::mutex> lock(g_ProxyStateMutex);
    auto it = g_ProxyConnStates.find(s);
    if (it != g_ProxyConnStates.end() && it->second->state == ProxyConnState::Direct) {
        it->second->state = ProxyConnState::Closed;
        it->second->cv.notify_all();
        g_ProxyConnStates.erase(it);
    }
}

// Called when the redirected real_connect/ConnectEx/WSAConnect to the proxy
// failed synchronously. Removes only the Pending entry created for this attempt.
void RemovePendingProxyOnConnectFailure(SOCKET s) {
    std::lock_guard<std::mutex> lock(g_ProxyStateMutex);
    auto it = g_ProxyConnStates.find(s);
    if (it != g_ProxyConnStates.end() && it->second->state == ProxyConnState::Pending) {
        it->second->state = ProxyConnState::Closed;
        it->second->pending = PendingProxy{};
        it->second->cv.notify_all();
        g_ProxyConnStates.erase(it);
    }
}

// A fresh connect() attempt on a socket that was only marked Blocked (for
// example a connected UDP/443 socket) clears the stale block so the new
// connection can be evaluated normally. Active tracked connections are untouched.
void ClearBlockedProxySocket(SOCKET s) {
    std::lock_guard<std::mutex> lock(g_ProxyStateMutex);
    auto it = g_ProxyConnStates.find(s);
    if (it != g_ProxyConnStates.end() && it->second->state == ProxyConnState::Blocked) {
        it->second->state = ProxyConnState::Closed;
        it->second->cv.notify_all();
        g_ProxyConnStates.erase(it);
    }
}

// Remove all Ghost state for a closing socket. Called from hook_closesocket
// before the real closesocket so a reused handle value never inherits old state.
void CloseProxySocketState(SOCKET s) {
    std::unique_lock<std::mutex> lock(g_ProxyStateMutex);
    g_QuicLoggedSockets.erase(s);
    auto it = g_ProxyConnStates.find(s);
    if (it == g_ProxyConnStates.end()) return;
    auto entry = it->second;
    if (entry->state == ProxyConnState::Handshaking) {
        // C-21: another thread is doing handshake I/O on this handle. If the
        // real closesocket ran now, the handle value could be reused by a new
        // socket and receive our CONNECT bytes. Wait (bounded: every handshake
        // step has a 5 s cap) for the handshake thread to finish first.
        entry->cv.wait_for(lock, std::chrono::seconds(12),
            [&entry] { return entry->state != ProxyConnState::Handshaking; });
        it = g_ProxyConnStates.find(s);
        if (it == g_ProxyConnStates.end() || it->second != entry) {
            entry->cv.notify_all();
            return;
        }
    }
    // Never NetLog while holding g_ProxyStateMutex: NetLog's send() goes through
    // hook_send -> GateSocketIo, which takes this same (non-recursive) mutex.
    bool timedOut = (entry->state == ProxyConnState::Handshaking);
    if (entry->state == ProxyConnState::Proxied) {
        g_activeConns--;
    }
    entry->state = ProxyConnState::Closed;
    entry->pending = PendingProxy{};
    g_ProxyConnStates.erase(it);
    entry->cv.notify_all();
    lock.unlock();
    if (timedOut) {
        NetLog("[Proxy] closesocket(%llu) waited 12s for an in-flight handshake; closing anyway",
            (unsigned long long)s);
    }
}

void MarkQuicRejectedLogged(SOCKET s, bool& firstLog) {
    std::lock_guard<std::mutex> lock(g_ProxyStateMutex);
    firstLog = g_QuicLoggedSockets.insert(s).second;
}

// Perform the actual tunnel handshake for a socket already connected (or
// connecting) to the upstream proxy. Called without holding any state lock.
static bool PerformPendingHandshakeIo(SOCKET s, const PendingProxy& pp, int& latencyMs) {
    // Wait until the proxy connect initiated in hook_connect/hook_ConnectEx completes.
    DWORD deadline = GetTickCount() + 5000;
    for (;;) {
        DWORD now = GetTickCount();
        DWORD remain = (deadline > now) ? (deadline - now) : 0;
        if (remain == 0) {
            NetLog("[Proxy] Wait for proxy connection timeout: %s:%d", pp.target_ip.c_str(), pp.target_port);
            return false;
        }
        fd_set wfds, efds;
        FD_ZERO(&wfds); FD_ZERO(&efds);
        FD_SET(s, &wfds); FD_SET(s, &efds);
        timeval tv = { (long)(remain / 1000), (long)((remain % 1000) * 1000) };
        int sel = select(0, NULL, &wfds, &efds, &tv);
        if (sel == SOCKET_ERROR) {
            int err = WSAGetLastError();
            if (err == WSAEINTR) continue;
            NetLog("[Proxy] Wait for proxy connection select failed (%d): %s:%d", err, pp.target_ip.c_str(), pp.target_port);
            return false;
        }
        if (sel == 0) {
            NetLog("[Proxy] Wait for proxy connection timeout: %s:%d", pp.target_ip.c_str(), pp.target_port);
            return false;
        }
        if (FD_ISSET(s, &efds)) {
            int err = 0; int len = sizeof(err);
            getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&err, &len);
            NetLog("[Proxy] Proxy connection error: %d (Target: %s:%d)", err, pp.target_ip.c_str(), pp.target_port);
            return false;
        }
        if (FD_ISSET(s, &wfds)) break;
    }

    // A failed non-blocking connect can signal writability; always verify SO_ERROR.
    {
        int soErr = 0; int len = sizeof(soErr);
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&soErr, &len) == SOCKET_ERROR) {
            NetLog("[Proxy] Proxy connection SO_ERROR query failed (%d): %s:%d",
                WSAGetLastError(), pp.target_ip.c_str(), pp.target_port);
            return false;
        }
        if (soErr != 0) {
            NetLog("[Proxy] Proxy connection error: %d (Target: %s:%d)", soErr, pp.target_ip.c_str(), pp.target_port);
            return false;
        }
    }

    int opt = 1;
    setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (char*)&opt, sizeof(opt));

    DWORD t0 = GetTickCount();
    bool ok = PerformHttpConnect(s, pp.target_ip.c_str(), pp.target_port, pp.target_family, pp.domain);

    // Send any initial data captured from ConnectEx
    if (ok && !pp.initial_data.empty()) {
        ScopedSocketIoTimeout ioTimeout(s, kHandshakeIoTimeoutMs);
        if (!SyncSend(s, pp.initial_data.data(), (int)pp.initial_data.size())) {
            ok = false;
        }
    }
    if (!ok) return false;
    latencyMs = (int)(GetTickCount() - t0);
    return true;
}

// --- EnsureProxyHandshake: unified state-machine gate for I/O hooks ---
// - NotTracked: socket has no Ghost state; caller classifies/handles it.
// - Proxied:    tunnel established; caller may perform real I/O.
// - Failed:     I/O must be refused with WSAGetLastError(); the application
//               keeps ownership of the socket and must close it normally.
// Concurrent callers on a Handshaking socket wait for the result instead of
// starting a second handshake or leaking raw traffic to the proxy.
ProxyHandshakeResult EnsureProxyHandshake(SOCKET s) {
    std::shared_ptr<ProxyConnEntry> entry;
    PendingProxy pp;
    {
        std::unique_lock<std::mutex> lock(g_ProxyStateMutex);
        auto it = g_ProxyConnStates.find(s);
        if (it == g_ProxyConnStates.end()) return ProxyHandshakeResult::NotTracked;
        entry = it->second;

        for (;;) {
            if (entry->state == ProxyConnState::Proxied) {
                return ProxyHandshakeResult::Proxied;
            }
            if (entry->state == ProxyConnState::Direct) {
                return ProxyHandshakeResult::PassThrough;
            }
            if (entry->state == ProxyConnState::Blocked) {
                WSASetLastError(entry->blockedError);
                return ProxyHandshakeResult::Failed;
            }
            if (entry->state == ProxyConnState::Closed) {
                WSASetLastError(WSAECONNRESET);
                return ProxyHandshakeResult::Failed;
            }
            if (entry->state == ProxyConnState::Handshaking) {
                entry->cv.wait(lock, [&entry] { return entry->state != ProxyConnState::Handshaking; });
                continue;
            }
            // Pending -> Handshaking (only one thread performs the handshake)
            entry->state = ProxyConnState::Handshaking;
            pp = std::move(entry->pending);
            entry->pending = PendingProxy{};
            break;
        }
    }

    int latencyMs = 0;
    bool ok = PerformPendingHandshakeIo(s, pp, latencyMs);

    bool committed = false;
    {
        std::lock_guard<std::mutex> lock(g_ProxyStateMutex);
        auto cur = g_ProxyConnStates.find(s);
        if (cur != g_ProxyConnStates.end() && cur->second == entry &&
            entry->state == ProxyConnState::Handshaking) {
            committed = true;
            if (ok) {
                entry->state = ProxyConnState::Proxied;
                g_activeConns++;
            } else {
                entry->state = ProxyConnState::Blocked;
                entry->blockedError = WSAECONNRESET;
            }
        }
        entry->cv.notify_all();
    }

    if (!committed) {
        // Socket was closed or the handle was reused while handshaking.
        // Never touch the (possibly reused) handle or leak an active-conn count.
        WSASetLastError(WSAECONNRESET);
        return ProxyHandshakeResult::Failed;
    }
    if (!ok) {
        NetLog("[Proxy] Handshake FAILED: %s:%d | %s (socket blocked until app closes)",
            pp.target_ip.c_str(), pp.target_port, pp.domain.c_str());
        WSASetLastError(WSAECONNRESET);
        return ProxyHandshakeResult::Failed;
    }
    g_lastLatency = latencyMs;
    NetLog("[Proxy] Handshake OK: %s:%d | %s (latency %dms)",
        pp.target_ip.c_str(), pp.target_port, pp.domain.c_str(), latencyMs);
    return ProxyHandshakeResult::Proxied;
}

// --- C-07: proactive handshake for non-blocking connects ---
// With a non-blocking socket the app waits for readiness via select/WSAPoll/
// WSAEventSelect instead of calling send/recv, so the lazy handshake in the
// I/O gate never runs for server-speaks-first protocols (SMTP, FTP, POP3...).
// After a WSAEWOULDBLOCK redirect we therefore run the handshake on a helper
// thread. Any app I/O issued meanwhile waits in EnsureProxyHandshake.
static std::atomic<int> g_BgHandshakeCount{ 0 };
static const int kMaxBgHandshakes = 256;

struct BgHandshakeArg {
    SOCKET s;
    std::weak_ptr<ProxyConnEntry> entry;
    HMODULE self;
};

static DWORD WINAPI BackgroundHandshakeThread(LPVOID param) {
    BgHandshakeArg* arg = (BgHandshakeArg*)param;
    HMODULE self = arg->self;
    bool stillOurs = false;
    {
        std::lock_guard<std::mutex> lock(g_ProxyStateMutex);
        auto e = arg->entry.lock();
        auto it = g_ProxyConnStates.find(arg->s);
        stillOurs = e && it != g_ProxyConnStates.end() && it->second == e &&
                    e->state == ProxyConnState::Pending;
    }
    // Only the entry registered by this connect is handshaken; a closed or
    // reused handle is left alone.
    if (stillOurs) EnsureProxyHandshake(arg->s);
    delete arg;
    g_BgHandshakeCount--;
    if (self) FreeLibraryAndExitThread(self, 0);
    return 0;
}

void StartBackgroundHandshake(SOCKET s) {
    std::shared_ptr<ProxyConnEntry> entry;
    {
        std::lock_guard<std::mutex> lock(g_ProxyStateMutex);
        auto it = g_ProxyConnStates.find(s);
        if (it == g_ProxyConnStates.end() || it->second->state != ProxyConnState::Pending) return;
        entry = it->second;
    }
    if (++g_BgHandshakeCount > kMaxBgHandshakes) {
        // Too many in flight: fall back to the lazy handshake on first I/O.
        g_BgHandshakeCount--;
        return;
    }
    // Hold a module reference so the DLL cannot be unloaded under the thread.
    HMODULE self = NULL;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
        (LPCWSTR)&BackgroundHandshakeThread, &self);
    BgHandshakeArg* arg = new (std::nothrow) BgHandshakeArg{ s, entry, self };
    HANDLE h = arg ? CreateThread(NULL, 0, BackgroundHandshakeThread, arg, 0, NULL) : NULL;
    if (!h) {
        delete arg;
        if (self) FreeLibrary(self);
        g_BgHandshakeCount--;
        return;
    }
    CloseHandle(h);
}
