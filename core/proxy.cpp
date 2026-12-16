#include "globals.h"

// --- Pending Proxy globals ---
std::unordered_map<SOCKET, PendingProxy> g_PendingProxySockets;
std::mutex g_PendingMutex;

// --- Proxy-Completed Sockets ---
std::unordered_set<SOCKET> g_ProxyCompletedSockets;
std::mutex g_ProxyCompletedMutex;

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
    bool use_brackets = (strchr(final_host, ':') != NULL);
    std::string authHeader;
    if (!proxyUser.empty() || !proxyPass.empty()) {
        authHeader = "Proxy-Authorization: Basic " + Base64EncodeCore(proxyUser + ":" + proxyPass) + "\x0d\x0a";
    }

    std::string hostPort = use_brackets
        ? ("[" + std::string(final_host) + "]:" + std::to_string(port))
        : (std::string(final_host) + ":" + std::to_string(port));
    std::string reqStr = "CONNECT " + hostPort + " HTTP/1.1\x0d\x0a"
        "Host: " + hostPort + "\x0d\x0a"
        "Proxy-Connection: Keep-Alive\x0d\x0a"
        "User-Agent: GhostProxifier/1.0\x0d\x0a" +
        authHeader + "\x0d\x0a";

    NetLog("[Proxy] Handshake Request: %s:%d (via %s:%d)", final_host, port, proxyIP.c_str(), proxyPort);

    NetLog("[Proxy] Sending CONNECT %s:%d", final_host, port);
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

// --- CompletePendingHandshake: finish deferred HTTP CONNECT before first data send ---
bool CompletePendingHandshake(SOCKET s) {
    PendingProxy pp;
    {
        std::lock_guard<std::mutex> lock(g_PendingMutex);
        auto it = g_PendingProxySockets.find(s);
        if (it == g_PendingProxySockets.end()) return true; // no pending
        pp = std::move(it->second);
        g_PendingProxySockets.erase(it);
    }

    // Ensure the connection to the proxy initiated in hook_connect/hook_ConnectEx is finished
    fd_set wfds, efds;
    FD_ZERO(&wfds); FD_ZERO(&efds);
    FD_SET(s, &wfds); FD_SET(s, &efds);
    timeval tv = { 5, 0 }; // 5s timeout
    GlobalConfig cfg;
    {
        std::lock_guard<std::mutex> lock(g_ConfigMutex);
        cfg = g_Config;
    }

    int sel = select(0, NULL, &wfds, &efds, &tv);
    if (sel <= 0) {
        NetLog("[Proxy] Wait for proxy connection timeout/fail (sel=%d): %s:%d", sel, pp.target_ip.c_str(), pp.target_port);
        return false;
    }
    if (FD_ISSET(s, &efds)) {
        int err = 0; int len = sizeof(err);
        getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&err, &len);
        NetLog("[Proxy] Proxy connection error: %d on %s:%d (Target: %s:%d)", err, cfg.ProxyIP.c_str(), cfg.ProxyPort, pp.target_ip.c_str(), pp.target_port);
        return false;
    }

    int opt = 1;
    setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (char*)&opt, sizeof(opt));

    DWORD t0 = GetTickCount();
    bool ok = PerformHttpConnect(s, pp.target_ip.c_str(), pp.target_port, pp.target_family, pp.domain);

    // Send any initial data from ConnectEx
    if (ok && !pp.initial_data.empty()) {
        if (!SyncSend(s, pp.initial_data.data(), (int)pp.initial_data.size())) {
            ok = false;
        }
    }

    if (ok) {
        int lat = (int)(GetTickCount() - t0);
        g_lastLatency = lat;
        g_activeConns++;
        NetLog("[Proxy] Handshake OK: %s:%d | %s (latency %dms)", pp.target_ip.c_str(), pp.target_port, pp.domain.c_str(), lat);
        std::lock_guard<std::mutex> lock(g_ProxyCompletedMutex);
        g_ProxyCompletedSockets.insert(s);
    }
    else {
        NetLog("[Proxy] Handshake FAILED: %s:%d | %s", pp.target_ip.c_str(), pp.target_port, pp.domain.c_str());
        // Put it back to avoid accidental direct connection bypass in next retry if app doesn't close socket
        std::lock_guard<std::mutex> lock(g_PendingMutex);
        g_PendingProxySockets[s] = std::move(pp);
    }
    return ok;
}
