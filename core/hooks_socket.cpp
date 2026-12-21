#include "globals.h"

// ============================================================================
// Socket Hook Implementations
// ============================================================================

// --- IsLoopbackSockaddr: 127.0.0.0/8, ::1 and v4-mapped 127/8 ---
static bool IsLoopbackSockaddr(const sockaddr* sa) {
    if (!sa) return false;
    if (sa->sa_family == AF_INET) {
        const sockaddr_in* p4 = (const sockaddr_in*)sa;
        return (ntohl(p4->sin_addr.s_addr) >> 24) == 127;
    }
    if (sa->sa_family == AF_INET6) {
        const sockaddr_in6* p6 = (const sockaddr_in6*)sa;
        if (IN6_IS_ADDR_V4MAPPED(&p6->sin6_addr)) {
            DWORD a4 = 0;
            memcpy(&a4, (const char*)&p6->sin6_addr + 12, 4);
            return (ntohl(a4) >> 24) == 127;
        }
        return IN6_IS_ADDR_LOOPBACK(&p6->sin6_addr) != 0;
    }
    return false;
}

// --- IsProxySockaddr: peer address/port matches the configured upstream proxy ---
static bool IsProxySockaddr(const sockaddr_storage& peer, const std::string& proxyIP, int proxyPort) {
    if (peer.ss_family == AF_INET) {
        const sockaddr_in* p4 = (const sockaddr_in*)&peer;
        in_addr configured = {};
        if (inet_pton(AF_INET, proxyIP.c_str(), &configured) != 1) return false;
        return p4->sin_addr.s_addr == configured.s_addr && ntohs(p4->sin_port) == proxyPort;
    }
    if (peer.ss_family == AF_INET6) {
        const sockaddr_in6* p6 = (const sockaddr_in6*)&peer;
        if (ntohs(p6->sin6_port) != proxyPort) return false;
        in_addr a4 = {};
        if (IN6_IS_ADDR_V4MAPPED(&p6->sin6_addr)) {
            memcpy(&a4, (const char*)&p6->sin6_addr + 12, 4);
            in_addr configured = {};
            if (inet_pton(AF_INET, proxyIP.c_str(), &configured) != 1) return false;
            return a4.s_addr == configured.s_addr;
        }
        in6_addr configured6 = {};
        if (inet_pton(AF_INET6, proxyIP.c_str(), &configured6) != 1) return false;
        return memcmp(&p6->sin6_addr, &configured6, sizeof(in6_addr)) == 0;
    }
    return false;
}

// --- IsProxyTarget: connect destination equals the configured proxy (IP AND port) ---
static bool IsProxyTarget(const sockaddr* name, int namelen, const std::string& proxyIP, int proxyPort) {
    if (!name) return false;
    int need = (name->sa_family == AF_INET) ? (int)sizeof(sockaddr_in)
             : (name->sa_family == AF_INET6) ? (int)sizeof(sockaddr_in6) : 0;
    if (need == 0 || namelen < need) return false;
    sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    memcpy(&ss, name, need);
    return IsProxySockaddr(ss, proxyIP, proxyPort);
}

// --- BuildProxySockaddr: proxy address in the same family as the app's socket ---
// For an AF_INET6 socket and an IPv4 proxy the address is v4-mapped, which only
// works when IPV6_V6ONLY is off (Windows defaults it to ON). Clear it first; if
// the socket is already bound the call may fail and connect reports the error.
static int BuildProxySockaddr(SOCKET s, int family, const std::string& proxyIP, int proxyPort,
    sockaddr_storage& p) {
    memset(&p, 0, sizeof(p));
    if (family == AF_INET) {
        sockaddr_in* p4 = (sockaddr_in*)&p;
        p4->sin_family = AF_INET;
        p4->sin_addr.s_addr = inet_addr(proxyIP.c_str());
        p4->sin_port = htons((u_short)proxyPort);
        return (int)sizeof(sockaddr_in);
    }
    sockaddr_in6* p6 = (sockaddr_in6*)&p;
    p6->sin6_family = AF_INET6;
    in_addr a4 = {};
    if (inet_pton(AF_INET, proxyIP.c_str(), &a4) == 1) {
        unsigned char* b = (unsigned char*)&p6->sin6_addr;
        b[10] = 0xff; b[11] = 0xff;
        memcpy(b + 12, &a4, 4);
        DWORD v6only = 0;
        if (setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char*)&v6only, sizeof(v6only)) != 0) {
            NetLog("[Proxy] Could not clear IPV6_V6ONLY on socket %llu (%d); v4-mapped proxy connect may fail",
                (unsigned long long)s, WSAGetLastError());
        }
    }
    else {
        inet_pton(AF_INET6, proxyIP.c_str(), &p6->sin6_addr);
    }
    p6->sin6_port = htons((u_short)proxyPort);
    return (int)sizeof(sockaddr_in6);
}

// --- IsDirectConnectStillValid: error after a direct connect attempt that does ---
// --- NOT mean the connection failed (in progress, or already connected).       ---
static bool IsDirectConnectStillValid(int err) {
    return err == WSAEWOULDBLOCK || err == WSAEALREADY || err == WSAEISCONN ||
           err == WSAEINPROGRESS || err == ERROR_IO_PENDING;
}

// --- GetSocketType: SO_TYPE of a socket, 0 when the query fails ---
static int GetSocketType(SOCKET s) {
    int type = 0;
    int optlen = sizeof(type);
    if (getsockopt(s, SOL_SOCKET, SO_TYPE, (char*)&type, &optlen) != 0) return 0;
    return type;
}

// --- Datagram connect handling ---
enum class DgramConnectAction { PassThrough, Block, RedirectDns, Socks5Udp };

static bool IsSocks5UdpEnabledAndSupported() {
    std::lock_guard<std::mutex> lock(g_ConfigMutex);
    if (g_Config.UdpMode != "socks5_udp") return false;
    return _stricmp(g_Config.ProxyType.c_str(), "SOCKS5") == 0 ||
           _stricmp(g_Config.ProxyType.c_str(), "Mixed") == 0;
}

static DgramConnectAction ClassifyDatagramConnect(const sockaddr* name, int namelen, int port,
    int dnsProxyPort, bool allowQuicBlock, bool allowSocks5Udp,
    sockaddr_storage& redir, int& redirLen) {
    if (port == 53 && dnsProxyPort > 0) {
        memset(&redir, 0, sizeof(redir));
        if (name->sa_family == AF_INET && namelen >= (int)sizeof(sockaddr_in)) {
            sockaddr_in* l4 = (sockaddr_in*)&redir;
            *l4 = *(const sockaddr_in*)name;
            l4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            l4->sin_port = htons((u_short)dnsProxyPort);
            redirLen = (int)sizeof(sockaddr_in);
            return DgramConnectAction::RedirectDns;
        }
        if (name->sa_family == AF_INET6 && namelen >= (int)sizeof(sockaddr_in6) &&
            IN6_IS_ADDR_V4MAPPED(&((const sockaddr_in6*)name)->sin6_addr)) {
            sockaddr_in6* l6 = (sockaddr_in6*)&redir;
            *l6 = *(const sockaddr_in6*)name;
            unsigned char* b = (unsigned char*)&l6->sin6_addr;
            memset(b, 0, 16);
            b[10] = 0xff; b[11] = 0xff;
            b[12] = 127; b[13] = 0; b[14] = 0; b[15] = 1;
            l6->sin6_port = htons((u_short)dnsProxyPort);
            redirLen = (int)sizeof(sockaddr_in6);
            return DgramConnectAction::RedirectDns;
        }
        // Native IPv6 DNS: the local DNS proxy only listens on 127.0.0.1, leave it alone.
    }
    if (allowSocks5Udp) return DgramConnectAction::Socks5Udp;
    // Block QUIC (UDP 443) to force Chrome/Edge fallback to TCP
    if (allowQuicBlock && port == 443) return DgramConnectAction::Block;
    return DgramConnectAction::PassThrough;
}

// --- ListenerTableHasPort: this process owns a TCP listener on the given port ---
// netPort is in network byte order (as stored in sockaddr_in::sin_port).
static bool ListenerTableHasPort(ULONG af, DWORD pid, USHORT netPort) {
    std::vector<BYTE> buf;
    DWORD size = 0;
    DWORD rc = ERROR_INSUFFICIENT_BUFFER;
    for (int attempt = 0; attempt < 4 && rc == ERROR_INSUFFICIENT_BUFFER; ++attempt) {
        if (size > 0) buf.resize(size);
        rc = GetExtendedTcpTable(buf.empty() ? nullptr : buf.data(), &size, FALSE, af,
            TCP_TABLE_OWNER_PID_LISTENER, 0);
    }
    if (rc != NO_ERROR || buf.empty()) return false;
    if (af == AF_INET) {
        const MIB_TCPTABLE_OWNER_PID* t = (const MIB_TCPTABLE_OWNER_PID*)buf.data();
        for (DWORD i = 0; i < t->dwNumEntries; ++i) {
            if (t->table[i].dwOwningPid == pid && (USHORT)(t->table[i].dwLocalPort & 0xFFFF) == netPort)
                return true;
        }
    } else {
        const MIB_TCP6TABLE_OWNER_PID* t = (const MIB_TCP6TABLE_OWNER_PID*)buf.data();
        for (DWORD i = 0; i < t->dwNumEntries; ++i) {
            if (t->table[i].dwOwningPid == pid && (USHORT)(t->table[i].dwLocalPort & 0xFFFF) == netPort)
                return true;
        }
    }
    return false;
}

// --- IsInboundAcceptedSocket: socket's local port is one this process listens on ---
// Connections returned by accept()/AcceptEx never pass through the connect
// hooks, so without this check every inbound connection would be classified
// as a pre-existing proxy bypass and refused.
static bool IsInboundAcceptedSocket(SOCKET s) {
    sockaddr_storage local;
    int llen = sizeof(local);
    if (getsockname(s, (sockaddr*)&local, &llen) != 0) return false;
    DWORD pid = GetCurrentProcessId();
    if (local.ss_family == AF_INET) {
        return ListenerTableHasPort(AF_INET, pid, ((const sockaddr_in*)&local)->sin_port);
    }
    if (local.ss_family == AF_INET6) {
        USHORT port = ((const sockaddr_in6*)&local)->sin6_port;
        return ListenerTableHasPort(AF_INET6, pid, port) || ListenerTableHasPort(AF_INET, pid, port);
    }
    return false;
}

// --- IsNonProxyExternalTcpSocket: check if a socket is a TCP socket connected ---
// --- to an external address (not localhost, not proxy). Used to block pre-    ---
// --- existing connections that bypass the proxy.                               ---
static bool IsNonProxyExternalTcpSocket(SOCKET s) {
    // Only block TCP sockets
    int type = 0;
    int optlen = sizeof(type);
    if (getsockopt(s, SOL_SOCKET, SO_TYPE, (char*)&type, &optlen) != 0) return false;
    if (type != SOCK_STREAM) return false;

    sockaddr_storage peer;
    int plen = sizeof(peer);
    if (getpeername(s, (sockaddr*)&peer, &plen) != 0) return false;

    // Allow localhost
    if (IsLoopbackSockaddr((const sockaddr*)&peer)) return false;

    // Allow connections to the proxy itself
    std::string proxyIP;
    int proxyPort;
    {
        std::lock_guard<std::mutex> lock(g_ConfigMutex);
        proxyIP = g_Config.ProxyIP;
        proxyPort = g_Config.ProxyPort;
    }
    if (IsProxySockaddr(peer, proxyIP, proxyPort)) return false;

    return true; // External TCP socket, not proxy
}

// --- IsConnectedQuicSocket: connected UDP socket whose peer port is 443 ---
static bool IsConnectedQuicSocket(SOCKET s) {
    int type = 0, optlen = sizeof(type);
    if (getsockopt(s, SOL_SOCKET, SO_TYPE, (char*)&type, &optlen) != 0 || type != SOCK_DGRAM) return false;
    sockaddr_storage peer;
    int plen = sizeof(peer);
    if (getpeername(s, (sockaddr*)&peer, &plen) != 0) return false;
    int port = 0;
    if (peer.ss_family == AF_INET) port = ntohs(((sockaddr_in*)&peer)->sin_port);
    else if (peer.ss_family == AF_INET6) port = ntohs(((sockaddr_in6*)&peer)->sin6_port);
    return port == 443;
}

// --- Traffic counter helpers: wrap real_* calls and increment global stats ---
static inline int ProxySend(SOCKET s, const char* buf, int len, int flags) {
    int ret = real_send(s, buf, len, flags);
    if (ret > 0) g_sentBytes += ret;
    return ret;
}
static inline int ProxyRecv(SOCKET s, char* buf, int len, int flags) {
    int ret = real_recv(s, buf, len, flags);
    if (ret > 0) g_recvBytes += ret;
    return ret;
}
static inline int ProxyWSASend(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount,
    LPDWORD lpNumberOfBytesSent, DWORD dwFlags,
    LPWSAOVERLAPPED lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    int ret = real_WSASend(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent, dwFlags, lpOverlapped, lpCompletionRoutine);
    if (ret == 0 && lpNumberOfBytesSent) g_sentBytes += *lpNumberOfBytesSent;
    return ret;
}
static inline int ProxyWSARecv(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount,
    LPDWORD lpNumberOfBytesRecvd, LPDWORD lpFlags,
    LPWSAOVERLAPPED lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    int ret = real_WSARecv(s, lpBuffers, dwBufferCount, lpNumberOfBytesRecvd, lpFlags, lpOverlapped, lpCompletionRoutine);
    if (ret == 0 && lpNumberOfBytesRecvd) g_recvBytes += *lpNumberOfBytesRecvd;
    return ret;
}

// --- Unified I/O gate for send/WSASend/recv/WSARecv ---
// Never closes application-owned handles. Blocked connections stay tracked as
// Blocked so every subsequent I/O call is refused until the app closes it.
enum class SocketGate { PassThrough, Proxied, Reject };

static SocketGate GateSocketIo(SOCKET s, const char* op) {
    for (;;) {
        ProxyHandshakeResult hs = EnsureProxyHandshake(s);
        if (hs == ProxyHandshakeResult::Proxied) return SocketGate::Proxied;
        if (hs == ProxyHandshakeResult::Failed) return SocketGate::Reject;
        if (hs == ProxyHandshakeResult::PassThrough) return SocketGate::PassThrough;

        // Untracked socket: it bypassed connect hooks (pre-existing before
        // injection, or an inbound connection from accept). Classify once
        // without touching the handle; the verdict is cached in the state table.
        int blockErr = 0;
        const char* reason = nullptr;
        bool inbound = false;
        if (IsNonProxyExternalTcpSocket(s)) {
            if (IsInboundAcceptedSocket(s)) {
                inbound = true;
            } else {
                blockErr = WSAECONNRESET;
                reason = "pre-existing non-proxy TCP connection";
            }
        } else if (IsConnectedQuicSocket(s)) {
            blockErr = WSAENETUNREACH;
            reason = "pre-existing QUIC UDP/443 connection";
        } else {
            return SocketGate::PassThrough;
        }

        bool inserted = false;
        bool retry = false;
        {
            std::lock_guard<std::mutex> lock(g_ProxyStateMutex);
            auto it = g_ProxyConnStates.find(s);
            if (it == g_ProxyConnStates.end()) {
                auto entry = std::make_shared<ProxyConnEntry>();
                if (inbound) {
                    entry->state = ProxyConnState::Direct;
                } else {
                    entry->state = ProxyConnState::Blocked;
                    entry->blockedError = blockErr;
                }
                g_ProxyConnStates.emplace(s, std::move(entry));
                inserted = true;
            } else {
                // Another thread registered/changed state for this socket
                // concurrently; re-evaluate through the state machine.
                retry = true;
            }
        }
        if (retry) continue;
        if (inbound) return SocketGate::PassThrough;
        if (inserted) {
            NetLog("[Proxy] Blocked socket %llu in %s (%s): refusing I/O with WSA error %d; handle left open for app to close",
                (unsigned long long)s, op, reason, blockErr);
        }
        WSASetLastError(blockErr);
        return SocketGate::Reject;
    }
}

BOOL PASCAL hook_ConnectEx(SOCKET s, const struct sockaddr* name, int namelen,
    PVOID lpSendBuffer, DWORD dwSendDataLength,
    LPDWORD lpBytesSent, LPOVERLAPPED lpOverlapped) {
    if (!g_Initialized) return real_ConnectEx(s, name, namelen, lpSendBuffer, dwSendDataLength, lpBytesSent, lpOverlapped);
    PerformLazyInitialization();
    ClearBlockedProxySocket(s);
    // ConnectEx is only valid on stream sockets; anything else goes straight to the real call.
    if (name && (name->sa_family == AF_INET || name->sa_family == AF_INET6) &&
        GetSocketType(s) == SOCK_STREAM) {
        char ip[INET6_ADDRSTRLEN] = { 0 };
        int port = 0;
        bool is_local = IsLoopbackSockaddr(name);
        std::string domain = "";
        if (name->sa_family == AF_INET) {
            sockaddr_in* t = (sockaddr_in*)name;
            port = ntohs(t->sin_port);
            inet_ntop(AF_INET, &(t->sin_addr), ip, INET_ADDRSTRLEN);
            GetDomainByRealIp(t->sin_addr.s_addr, domain);
        }
        else {
            sockaddr_in6* t = (sockaddr_in6*)name;
            port = ntohs(t->sin6_port);
            if (IN6_IS_ADDR_V4MAPPED(&t->sin6_addr)) {
                struct in_addr addr4;
                memcpy(&addr4, (char*)&t->sin6_addr + 12, 4);
                inet_ntop(AF_INET, &addr4, ip, INET_ADDRSTRLEN);
                GetDomainByRealIp(addr4.s_addr, domain);
            }
            else {
                inet_ntop(AF_INET6, &(t->sin6_addr), ip, INET6_ADDRSTRLEN);
            }
        }
        std::string proxyIP;
        int proxyPort;
        std::string nodeName;
        {
            std::lock_guard<std::mutex> lock(g_ConfigMutex);
            proxyIP = g_Config.ProxyIP;
            proxyPort = g_Config.ProxyPort;
            nodeName = g_Config.NodeName;
        }
        bool toProxy = IsProxyTarget(name, namelen, proxyIP, proxyPort);
        if (!is_local && HasActiveTrackedProxySocket(s)) {
            WSASetLastError(WSAEISCONN);
            return FALSE;
        }
        // C-17: ConnectEx (used by Chromium/.NET) must apply the same DoH block
        // as connect/WSAConnect.
        if (!is_local && !toProxy && IsKnownDoHServer(ip, port)) {
            NetLog("[DNS] Blocking DoH server %s:%d (ConnectEx) to force DNS fallback", ip, port);
            WSASetLastError(WSAECONNREFUSED);
            return FALSE;
        }
        if (!is_local && (toProxy || ShouldRouteDirect(ip, domain))) {
            // Intentionally direct: record it so the I/O gate does not mistake
            // it for a pre-existing bypass connection.
            if (!toProxy) NetLog("[Route] Direct ConnectEx: %s:%d | %s", ip, port, domain.c_str());
            RegisterDirectSocket(s);
            BOOL res = real_ConnectEx(s, name, namelen, lpSendBuffer, dwSendDataLength, lpBytesSent, lpOverlapped);
            int err = WSAGetLastError();
            if (!res && !IsDirectConnectStillValid(err)) RemoveDirectSocketOnConnectFailure(s);
            WSASetLastError(err);
            return res;
        }
        if (!is_local) {
            NetLog("[Proxy] ConnectEx: %s:%d | %s", ip, port, domain.c_str());
            bool sync = false;
            { std::lock_guard<std::mutex> lock(g_ConfigMutex); sync = g_Config.SyncHandshake; }
            // Save target info for deferred handshake.
            // C-14: the redirected ConnectEx sends no data, so its completion
            // reports 0 bytes transferred. In async mode we must therefore NOT
            // replay lpSendBuffer ourselves: a correct app sees 0 bytes sent and
            // resends the data with WSASend, which would duplicate it. Only the
            // synchronous-handshake path (which reports the real count via
            // lpBytesSent) keeps the initial data.
            PendingProxy pp = { ip, port, name->sa_family, domain, {} };
            if (sync && lpSendBuffer && dwSendDataLength > 0) {
                pp.initial_data.assign((char*)lpSendBuffer, (char*)lpSendBuffer + dwSendDataLength);
            }
            DWORD initialLen = (DWORD)pp.initial_data.size();
            RegisterPendingProxy(s, std::move(pp));
            // Redirect ConnectEx to proxy, suppress initial data (will be sent after handshake)
            sockaddr_storage p;
            int p_len = BuildProxySockaddr(s, name->sa_family, proxyIP, proxyPort, p);

            BOOL res = real_ConnectEx(s, (const sockaddr*)&p, p_len, NULL, 0, lpBytesSent, lpOverlapped);
            int err = WSAGetLastError();
            if (!res && err != ERROR_IO_PENDING) {
                NetLog("[Proxy] ConnectEx to proxy failed: %d (Family: %d)", err, name->sa_family);
                RemovePendingProxyOnConnectFailure(s);
                WSASetLastError(err);
                return FALSE;
            }

            if (sync) {
                if (EnsureProxyHandshake(s) == ProxyHandshakeResult::Proxied) {
                    if (lpBytesSent) *lpBytesSent = initialLen;
                    return TRUE;
                } else {
                    WSASetLastError(WSAECONNRESET);
                    return FALSE;
                }
            }
            WSASetLastError(err);
            return res;
        }
    }
    return real_ConnectEx(s, name, namelen, lpSendBuffer, dwSendDataLength,
        lpBytesSent, lpOverlapped);
}

int WINAPI hook_WSAConnect(SOCKET s, const sockaddr* name, int namelen,
    LPWSABUF lpCallerData, LPWSABUF lpCalleeData,
    LPQOS lpSQOS, LPQOS lpGQOS) {
    if (!g_Initialized) return real_WSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
    ClearBlockedProxySocket(s);
    if (name && (name->sa_family == AF_INET || name->sa_family == AF_INET6)) {
        char ip[INET6_ADDRSTRLEN] = { 0 };
        int port = 0;
        bool is_local = IsLoopbackSockaddr(name);
        std::string domain = "";
        if (name->sa_family == AF_INET) {
            sockaddr_in* t = (sockaddr_in*)name;
            port = ntohs(t->sin_port);
            inet_ntop(AF_INET, &(t->sin_addr), ip, INET_ADDRSTRLEN);
            GetDomainByRealIp(t->sin_addr.s_addr, domain);
        }
        else {
            sockaddr_in6* t = (sockaddr_in6*)name;
            port = ntohs(t->sin6_port);
            if (IN6_IS_ADDR_V4MAPPED(&t->sin6_addr)) {
                struct in_addr addr4;
                memcpy(&addr4, (char*)&t->sin6_addr + 12, 4);
                inet_ntop(AF_INET, &addr4, ip, INET_ADDRSTRLEN);
                GetDomainByRealIp(addr4.s_addr, domain);
            }
            else {
                inet_ntop(AF_INET6, &(t->sin6_addr), ip, INET6_ADDRSTRLEN);
            }
        }
        std::string proxyIP;
        int proxyPort;
        std::string nodeName;
        int dnsProxyPort;
        {
            std::lock_guard<std::mutex> lock(g_ConfigMutex);
            proxyIP = g_Config.ProxyIP;
            proxyPort = g_Config.ProxyPort;
            nodeName = g_Config.NodeName;
            // DNS redirection to the local gateway only in dot mode (matches
            // sendto); QUIC blocking below applies in every mode.
            dnsProxyPort = (g_Config.DnsMode == "dot") ? g_Config.DnsProxyPort : 0;
        }

        int sockType = GetSocketType(s);
        if (sockType != SOCK_STREAM) {
            if (sockType == SOCK_DGRAM && !is_local) {
                bool directRule = ShouldRouteDirect(ip, domain);
                std::string udpMode;
                { std::lock_guard<std::mutex> lock(g_ConfigMutex); udpMode = g_Config.UdpMode; }
                bool allowQuicBlock = (!directRule && udpMode == "block_quic");
                bool allowSocks5Udp = (!directRule && IsSocks5UdpEnabledAndSupported());
                sockaddr_storage redir;
                int redirLen = 0;
                switch (ClassifyDatagramConnect(name, namelen, port,
                            directRule ? 0 : dnsProxyPort, allowQuicBlock, allowSocks5Udp, redir, redirLen)) {
                case DgramConnectAction::Block:
                    NetLog("[QUIC] Blocking UDP 443 WSAConnect to %s:%d to force TCP fallback", ip, port);
                    WSASetLastError(WSAENETUNREACH);
                    return SOCKET_ERROR;
                case DgramConnectAction::RedirectDns:
                    return real_WSAConnect(s, (const sockaddr*)&redir, redirLen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
                case DgramConnectAction::Socks5Udp: {
                    sockaddr_storage relay = {};
                    int relayLen = 0;
                    if (EnsureSocks5UdpAssociate(s, relay, relayLen) &&
                        RegisterUdpConnectedPeer(s, name, namelen, relay, relayLen)) {
                        NetLog("[UDP] WSAConnect via SOCKS5 UDP Associate: %s:%d", ip, port);
                        return real_WSAConnect(s, (const sockaddr*)&relay, relayLen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
                    }
                    break;
                }
                default:
                    break;
                }
            }
            return real_WSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
        }

        if (IsKnownDoHServer(ip, port)) {
            NetLog("[DNS] Blocking DoH server %s:%d to force DNS fallback", ip, port);
            WSASetLastError(WSAECONNREFUSED);
            return SOCKET_ERROR;
        }

        bool toProxy = IsProxyTarget(name, namelen, proxyIP, proxyPort);
        if (!is_local && HasActiveTrackedProxySocket(s)) {
            WSASetLastError(WSAEISCONN);
            return SOCKET_ERROR;
        }
        if (!is_local && (toProxy || ShouldRouteDirect(ip, domain))) {
            if (!toProxy) NetLog("[Route] Direct WSAConnect: %s:%d | %s", ip, port, domain.c_str());
            RegisterDirectSocket(s);
            int res = real_WSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
            int err = WSAGetLastError();
            if (res == SOCKET_ERROR && !IsDirectConnectStillValid(err)) RemoveDirectSocketOnConnectFailure(s);
            WSASetLastError(err);
            return res;
        }

        if (!is_local) {
            // Check if socket is already connected to avoid 10056 (WSAEISCONN)
            sockaddr_storage peer;
            int plen = sizeof(peer);
            if (getpeername(s, (sockaddr*)&peer, &plen) == 0) {
                return real_WSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
            }

            NetLog("[Proxy] WSAConnect: %s:%d (Family: %d) | %s", ip, port, name->sa_family, domain.c_str());
            // Save target info for deferred HTTP CONNECT handshake
            RegisterPendingProxy(s, PendingProxy{ ip, port, name->sa_family, domain, {} });
            // Redirect connect to proxy (keep original socket blocking mode)
            sockaddr_storage p;
            int p_len = BuildProxySockaddr(s, name->sa_family, proxyIP, proxyPort, p);

            int res = real_WSAConnect(s, (const sockaddr*)&p, p_len, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
            int err = WSAGetLastError();
            if (res == SOCKET_ERROR && err != WSAEWOULDBLOCK) {
                NetLog("[Proxy] WSAConnect to proxy failed: %d (Family: %d)", err, name->sa_family);
                RemovePendingProxyOnConnectFailure(s);
                WSASetLastError(err);
                return res;
            }

            bool sync = false;
            { std::lock_guard<std::mutex> lock(g_ConfigMutex); sync = g_Config.SyncHandshake; }
            if (sync) {
                if (EnsureProxyHandshake(s) == ProxyHandshakeResult::Proxied) {
                    return 0;
                } else {
                    WSASetLastError(WSAECONNRESET);
                    return SOCKET_ERROR;
                }
            }
            // C-07: non-blocking socket -> handshake proactively so protocols
            // where the server speaks first do not stall on select/poll.
            if (res == SOCKET_ERROR && err == WSAEWOULDBLOCK) StartBackgroundHandshake(s);
            WSASetLastError(err);
            return res;
        }
    }
    return real_WSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS,
        lpGQOS);
}

int WINAPI hook_connect(SOCKET s, const sockaddr* name, int namelen) {
    if (!g_Initialized) return real_connect(s, name, namelen);
    PerformLazyInitialization();
    ClearBlockedProxySocket(s);
    if (name && (name->sa_family == AF_INET || name->sa_family == AF_INET6)) {
        char ip[INET6_ADDRSTRLEN] = { 0 };
        int port = 0;
        bool is_local = IsLoopbackSockaddr(name);
        std::string domain = "";

        std::string proxyIP;
        int proxyPort;
        std::string nodeName;
        int dnsProxyPort;
        {
            std::lock_guard<std::mutex> lock(g_ConfigMutex);
            proxyIP = g_Config.ProxyIP;
            proxyPort = g_Config.ProxyPort;
            nodeName = g_Config.NodeName;
            // DNS redirection to the local gateway only in dot mode (matches
            // sendto); QUIC blocking below applies in every mode.
            dnsProxyPort = (g_Config.DnsMode == "dot") ? g_Config.DnsProxyPort : 0;
        }

        if (name->sa_family == AF_INET) {
            sockaddr_in* t = (sockaddr_in*)name;
            port = ntohs(t->sin_port);
            inet_ntop(AF_INET, &(t->sin_addr), ip, INET_ADDRSTRLEN);
            GetDomainByRealIp(t->sin_addr.s_addr, domain);
        }
        else {
            sockaddr_in6* t = (sockaddr_in6*)name;
            port = ntohs(t->sin6_port);
            if (IN6_IS_ADDR_V4MAPPED(&t->sin6_addr)) {
                struct in_addr addr4;
                memcpy(&addr4, (char*)&t->sin6_addr + 12, 4);
                inet_ntop(AF_INET, &addr4, ip, INET_ADDRSTRLEN);
                GetDomainByRealIp(addr4.s_addr, domain);
            }
            else {
                inet_ntop(AF_INET6, &(t->sin6_addr), ip, INET6_ADDRSTRLEN);
            }
        }

        int sockType = GetSocketType(s);
        if (sockType != SOCK_STREAM) {
            if (sockType == SOCK_DGRAM && !is_local) {
                bool directRule = ShouldRouteDirect(ip, domain);
                std::string udpMode;
                { std::lock_guard<std::mutex> lock(g_ConfigMutex); udpMode = g_Config.UdpMode; }
                bool allowQuicBlock = (!directRule && udpMode == "block_quic");
                bool allowSocks5Udp = (!directRule && IsSocks5UdpEnabledAndSupported());
                sockaddr_storage redir;
                int redirLen = 0;
                switch (ClassifyDatagramConnect(name, namelen, port,
                            directRule ? 0 : dnsProxyPort, allowQuicBlock, allowSocks5Udp, redir, redirLen)) {
                case DgramConnectAction::Block:
                    NetLog("[QUIC] Blocking UDP 443 to %s:%d to force TCP fallback", ip, port);
                    WSASetLastError(WSAENETUNREACH);
                    return SOCKET_ERROR;
                case DgramConnectAction::RedirectDns:
                    return real_connect(s, (const sockaddr*)&redir, redirLen);
                case DgramConnectAction::Socks5Udp: {
                    sockaddr_storage relay = {};
                    int relayLen = 0;
                    if (EnsureSocks5UdpAssociate(s, relay, relayLen) &&
                        RegisterUdpConnectedPeer(s, name, namelen, relay, relayLen)) {
                        NetLog("[UDP] connect via SOCKS5 UDP Associate: %s:%d", ip, port);
                        return real_connect(s, (const sockaddr*)&relay, relayLen);
                    }
                    break;
                }
                default:
                    break;
                }
            }
            return real_connect(s, name, namelen);
        }

        if (IsKnownDoHServer(ip, port)) {
            NetLog("[DNS] Blocking DoH server %s:%d to force DNS fallback", ip, port);
            WSASetLastError(WSAECONNREFUSED);
            return SOCKET_ERROR;
        }
        bool toProxy = IsProxyTarget(name, namelen, proxyIP, proxyPort);
        if (!is_local && HasActiveTrackedProxySocket(s)) {
            WSASetLastError(WSAEISCONN);
            return SOCKET_ERROR;
        }
        if (!is_local && (toProxy || ShouldRouteDirect(ip, domain))) {
            if (!toProxy) NetLog("[Route] Direct connect: %s:%d | %s", ip, port, domain.c_str());
            RegisterDirectSocket(s);
            int res = real_connect(s, name, namelen);
            int err = WSAGetLastError();
            if (res == SOCKET_ERROR && !IsDirectConnectStillValid(err)) RemoveDirectSocketOnConnectFailure(s);
            WSASetLastError(err);
            return res;
        }
        if (!is_local) {
            NetLog("[Proxy] connect: %s:%d (Family: %d) | %s", ip, port, name->sa_family, domain.c_str());
            // Save target info for deferred HTTP CONNECT handshake
            RegisterPendingProxy(s, PendingProxy{ ip, port, name->sa_family, domain, {} });
            // Redirect connect to proxy (keep original socket blocking mode)
            sockaddr_storage p;
            int p_len = BuildProxySockaddr(s, name->sa_family, proxyIP, proxyPort, p);

            int res = real_connect(s, (const sockaddr*)&p, p_len);
            int err = WSAGetLastError();
            if (res == SOCKET_ERROR && err != WSAEWOULDBLOCK) {
                NetLog("[Proxy] connect to proxy failed: %d (Family: %d)", err, name->sa_family);
                RemovePendingProxyOnConnectFailure(s);
                WSASetLastError(err);
                return res;
            }

            bool sync = false;
            { std::lock_guard<std::mutex> lock(g_ConfigMutex); sync = g_Config.SyncHandshake; }
            if (sync) {
                if (EnsureProxyHandshake(s) == ProxyHandshakeResult::Proxied) {
                    return 0;
                } else {
                    WSASetLastError(WSAECONNRESET);
                    return SOCKET_ERROR;
                }
            }
            // C-07: non-blocking socket -> handshake proactively so protocols
            // where the server speaks first do not stall on select/poll.
            if (res == SOCKET_ERROR && err == WSAEWOULDBLOCK) StartBackgroundHandshake(s);
            WSASetLastError(err);
            return res;
        }
    }
    return real_connect(s, name, namelen);
}

// --- Unified send/recv hooks ---
// On a blocked or failed-handshake socket each entry point returns SOCKET_ERROR
// with the recorded Winsock error and leaves the handle alive so the app can
// close it normally. Overlapped calls fail synchronously before submitting any
// operation, so no completion notification is queued for rejected I/O.
int WINAPI hook_send(SOCKET s, const char* buf, int len, int flags) {
    if (!g_Initialized) return real_send(s, buf, len, flags);
    sockaddr_storage peer = {}, relay = {};
    int peerLen = 0, relayLen = 0;
    if (GetUdpConnectedPeer(s, peer, peerLen, relay, relayLen)) {
        std::vector<char> wrapped;
        if (WrapSocks5UdpPacket((const sockaddr*)&peer, peerLen, buf, len, wrapped)) {
            int sent = real_send(s, wrapped.data(), (int)wrapped.size(), flags);
            if (sent == SOCKET_ERROR) return SOCKET_ERROR;
            g_sentBytes += (uint64_t)len;
            return len;
        }
    }
    switch (GateSocketIo(s, "send")) {
    case SocketGate::Reject:  return SOCKET_ERROR;
    case SocketGate::Proxied: return ProxySend(s, buf, len, flags);
    default:                  return real_send(s, buf, len, flags);
    }
}

int WINAPI hook_WSASend(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount,
    LPDWORD lpNumberOfBytesSent, DWORD dwFlags,
    LPWSAOVERLAPPED lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    if (!g_Initialized) return real_WSASend(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent, dwFlags, lpOverlapped, lpCompletionRoutine);
    sockaddr_storage peer = {}, relay = {};
    int peerLen = 0, relayLen = 0;
    if (GetUdpConnectedPeer(s, peer, peerLen, relay, relayLen) && lpBuffers && dwBufferCount > 0) {
        std::vector<char> payload;
        for (DWORD i = 0; i < dwBufferCount; ++i) {
            if (lpBuffers[i].buf && lpBuffers[i].len > 0) {
                payload.insert(payload.end(), lpBuffers[i].buf, lpBuffers[i].buf + lpBuffers[i].len);
            }
        }
        std::vector<char> wrapped;
        if (WrapSocks5UdpPacket((const sockaddr*)&peer, peerLen, payload.data(), (int)payload.size(), wrapped)) {
            WSABUF wbuf{ (ULONG)wrapped.size(), wrapped.data() };
            DWORD sent = 0;
            int ret = real_WSASend(s, &wbuf, 1, &sent, dwFlags, lpOverlapped, lpCompletionRoutine);
            if (ret == 0) {
                if (lpNumberOfBytesSent) *lpNumberOfBytesSent = (DWORD)payload.size();
                g_sentBytes += (uint64_t)payload.size();
            }
            return ret;
        }
    }
    switch (GateSocketIo(s, "WSASend")) {
    case SocketGate::Reject:  return SOCKET_ERROR;
    case SocketGate::Proxied: return ProxyWSASend(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent, dwFlags, lpOverlapped, lpCompletionRoutine);
    default:                  return real_WSASend(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent, dwFlags, lpOverlapped, lpCompletionRoutine);
    }
}

int WINAPI hook_recv(SOCKET s, char* buf, int len, int flags) {
    if (!g_Initialized) return real_recv(s, buf, len, flags);
    sockaddr_storage peer = {}, relay = {};
    int peerLen = 0, relayLen = 0;
    if (GetUdpConnectedPeer(s, peer, peerLen, relay, relayLen)) {
        int ret = real_recv(s, buf, len, flags);
        if (ret > 0) UnwrapSocks5UdpPacketIfFromRelay(s, NULL, 0, buf, ret, NULL, NULL);
        return ret;
    }
    switch (GateSocketIo(s, "recv")) {
    case SocketGate::Reject:  return SOCKET_ERROR;
    case SocketGate::Proxied: return ProxyRecv(s, buf, len, flags);
    default:                  return real_recv(s, buf, len, flags);
    }
}

int WINAPI hook_WSARecv(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount, LPDWORD lpNumberOfBytesRecvd, LPDWORD lpFlags, LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    if (!g_Initialized) return real_WSARecv(s, lpBuffers, dwBufferCount, lpNumberOfBytesRecvd, lpFlags, lpOverlapped, lpCompletionRoutine);
    sockaddr_storage peer = {}, relay = {};
    int peerLen = 0, relayLen = 0;
    if (GetUdpConnectedPeer(s, peer, peerLen, relay, relayLen)) {
        int ret = real_WSARecv(s, lpBuffers, dwBufferCount, lpNumberOfBytesRecvd, lpFlags, lpOverlapped, lpCompletionRoutine);
        if (ret == 0 && lpNumberOfBytesRecvd && *lpNumberOfBytesRecvd > 0) {
            UnwrapSocks5UdpWsaBufIfFromRelay(s, NULL, 0, lpBuffers, dwBufferCount, *lpNumberOfBytesRecvd, NULL, NULL);
        }
        return ret;
    }
    switch (GateSocketIo(s, "WSARecv")) {
    case SocketGate::Reject:  return SOCKET_ERROR;
    case SocketGate::Proxied: return ProxyWSARecv(s, lpBuffers, dwBufferCount, lpNumberOfBytesRecvd, lpFlags, lpOverlapped, lpCompletionRoutine);
    default:                  return real_WSARecv(s, lpBuffers, dwBufferCount, lpNumberOfBytesRecvd, lpFlags, lpOverlapped, lpCompletionRoutine);
    }
}

int WINAPI hook_sendto(SOCKET s, const char* buf, int len, int flags,
    const struct sockaddr* to, int tolen) {
    if (!g_Initialized) return real_sendto(s, buf, len, flags, to, tolen);
    PerformLazyInitialization();
    int dnsProxyPort;
    std::string dnsMode, udpMode;
    {
        std::lock_guard<std::mutex> lock(g_ConfigMutex);
        dnsProxyPort = g_Config.DnsProxyPort;
        dnsMode = g_Config.DnsMode;
        udpMode = g_Config.UdpMode;
    }
    if (to && (to->sa_family == AF_INET || to->sa_family == AF_INET6) &&
        !IsLoopbackSockaddr(to) && GetSocketType(s) == SOCK_DGRAM) {
        char ip[INET6_ADDRSTRLEN] = {};
        int target_port = 0;
        std::string domain;
        if (to->sa_family == AF_INET) {
            const auto* t4 = (const sockaddr_in*)to;
            target_port = ntohs(t4->sin_port);
            inet_ntop(AF_INET, &t4->sin_addr, ip, sizeof(ip));
            GetDomainByRealIp(t4->sin_addr.s_addr, domain);
        } else {
            const auto* t6 = (const sockaddr_in6*)to;
            target_port = ntohs(t6->sin6_port);
            if (IN6_IS_ADDR_V4MAPPED(&t6->sin6_addr)) {
                in_addr a4; memcpy(&a4, (const char*)&t6->sin6_addr + 12, 4);
                inet_ntop(AF_INET, &a4, ip, sizeof(ip));
                GetDomainByRealIp(a4.s_addr, domain);
            } else {
                inet_ntop(AF_INET6, &t6->sin6_addr, ip, sizeof(ip));
            }
        }
        bool directRule = ShouldRouteDirect(ip, domain);
        bool allowQuicBlock = (!directRule && udpMode == "block_quic");
        bool allowSocks5Udp = (!directRule && IsSocks5UdpEnabledAndSupported());
        sockaddr_storage redir;
        int redirLen = 0;
        switch (ClassifyDatagramConnect(to, tolen, target_port,
                    (!directRule && dnsMode == "dot") ? dnsProxyPort : 0,
                    allowQuicBlock, allowSocks5Udp, redir, redirLen)) {
        case DgramConnectAction::Block: {
            bool firstLog = false;
            MarkQuicRejectedLogged(s, firstLog);
            if (firstLog) {
                NetLog("[QUIC] Blocking QUIC sendto on socket %llu (handle left open) to force TCP fallback",
                    (unsigned long long)s);
            }
            WSASetLastError(WSAENETUNREACH);
            return SOCKET_ERROR;
        }
        case DgramConnectAction::RedirectDns:
            NetLog("[DNS] hook_sendto: Translated Family:%d to 127.0.0.1:%d", to->sa_family, dnsProxyPort);
            return real_sendto(s, buf, len, flags, (sockaddr*)&redir, redirLen);
        case DgramConnectAction::Socks5Udp: {
            sockaddr_storage relay = {};
            int relayLen = 0;
            std::vector<char> wrapped;
            if (EnsureSocks5UdpAssociate(s, relay, relayLen) &&
                WrapSocks5UdpPacket(to, tolen, buf, len, wrapped)) {
                int sent = real_sendto(s, wrapped.data(), (int)wrapped.size(), flags, (const sockaddr*)&relay, relayLen);
                if (sent == SOCKET_ERROR) return SOCKET_ERROR;
                g_sentBytes += (uint64_t)len;
                return len;
            }
            break;
        }
        default:
            break;
        }
    }
    return real_sendto(s, buf, len, flags, to, tolen);
}

int WINAPI hook_WSASendTo(
    SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount,
    LPDWORD lpNumberOfBytesSent, DWORD dwFlags, const struct sockaddr* lpTo,
    int iTolen, LPWSAOVERLAPPED lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    if (!g_Initialized) return real_WSASendTo(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent, dwFlags, lpTo, iTolen, lpOverlapped, lpCompletionRoutine);
    PerformLazyInitialization();
    int dnsProxyPort;
    std::string dnsMode, udpMode;
    {
        std::lock_guard<std::mutex> lock(g_ConfigMutex);
        dnsProxyPort = g_Config.DnsProxyPort;
        dnsMode = g_Config.DnsMode;
        udpMode = g_Config.UdpMode;
    }
    if (lpTo && (lpTo->sa_family == AF_INET || lpTo->sa_family == AF_INET6) &&
        !IsLoopbackSockaddr(lpTo) && GetSocketType(s) == SOCK_DGRAM) {
        char ip[INET6_ADDRSTRLEN] = {};
        int target_port = 0;
        std::string domain;
        if (lpTo->sa_family == AF_INET) {
            const auto* t4 = (const sockaddr_in*)lpTo;
            target_port = ntohs(t4->sin_port);
            inet_ntop(AF_INET, &t4->sin_addr, ip, sizeof(ip));
            GetDomainByRealIp(t4->sin_addr.s_addr, domain);
        } else {
            const auto* t6 = (const sockaddr_in6*)lpTo;
            target_port = ntohs(t6->sin6_port);
            if (IN6_IS_ADDR_V4MAPPED(&t6->sin6_addr)) {
                in_addr a4; memcpy(&a4, (const char*)&t6->sin6_addr + 12, 4);
                inet_ntop(AF_INET, &a4, ip, sizeof(ip));
                GetDomainByRealIp(a4.s_addr, domain);
            } else {
                inet_ntop(AF_INET6, &t6->sin6_addr, ip, sizeof(ip));
            }
        }
        bool directRule = ShouldRouteDirect(ip, domain);
        bool allowQuicBlock = (!directRule && udpMode == "block_quic");
        bool allowSocks5Udp = (!directRule && IsSocks5UdpEnabledAndSupported());
        sockaddr_storage redir;
        int redirLen = 0;
        switch (ClassifyDatagramConnect(lpTo, iTolen, target_port,
                    (!directRule && dnsMode == "dot") ? dnsProxyPort : 0,
                    allowQuicBlock, allowSocks5Udp, redir, redirLen)) {
        case DgramConnectAction::Block: {
            bool firstLog = false;
            MarkQuicRejectedLogged(s, firstLog);
            if (firstLog) {
                NetLog("[QUIC] Blocking QUIC WSASendTo on socket %llu (handle left open) to force TCP fallback",
                    (unsigned long long)s);
            }
            WSASetLastError(WSAENETUNREACH);
            return SOCKET_ERROR;
        }
        case DgramConnectAction::RedirectDns:
            NetLog("[DNS] hook_WSASendTo: Translated to 127.0.0.1:%d", dnsProxyPort);
            return real_WSASendTo(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent,
                dwFlags, (sockaddr*)&redir, redirLen, lpOverlapped,
                lpCompletionRoutine);
        case DgramConnectAction::Socks5Udp: {
            sockaddr_storage relay = {};
            int relayLen = 0;
            if (lpBuffers && dwBufferCount > 0 && EnsureSocks5UdpAssociate(s, relay, relayLen)) {
                std::vector<char> payload;
                for (DWORD i = 0; i < dwBufferCount; ++i) {
                    if (lpBuffers[i].buf && lpBuffers[i].len > 0) {
                        payload.insert(payload.end(), lpBuffers[i].buf, lpBuffers[i].buf + lpBuffers[i].len);
                    }
                }
                std::vector<char> wrapped;
                if (WrapSocks5UdpPacket(lpTo, iTolen, payload.data(), (int)payload.size(), wrapped)) {
                    WSABUF wbuf{ (ULONG)wrapped.size(), wrapped.data() };
                    DWORD sent = 0;
                    int ret = real_WSASendTo(s, &wbuf, 1, &sent, dwFlags, (const sockaddr*)&relay, relayLen, lpOverlapped, lpCompletionRoutine);
                    if (ret == 0) {
                        if (lpNumberOfBytesSent) *lpNumberOfBytesSent = (DWORD)payload.size();
                        g_sentBytes += (uint64_t)payload.size();
                    }
                    return ret;
                }
            }
            break;
        }
        default:
            break;
        }
    }
    return real_WSASendTo(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent,
        dwFlags, lpTo, iTolen, lpOverlapped,
        lpCompletionRoutine);
}

// Parse a DNS reply (bounds-checked), record IP->domain mappings for the connect
// hooks and return the A records as a comma-separated string for logging.
static std::string CollectDnsAnswersForLog(const char* buf, int len) {
    std::string ips;
    if (!buf || len < 12) return ips;
    std::string queryDomain;
    std::vector<DWORD> v4;
    ParseDnsResponse(buf, len, &queryDomain, &v4, nullptr);
    for (DWORD net_ip : v4) {
        char ip[INET_ADDRSTRLEN] = { 0 };
        in_addr a; a.s_addr = net_ip;
        inet_ntop(AF_INET, &a, ip, sizeof(ip));
        if (!ips.empty()) ips += ", ";
        ips += ip;
        if (!queryDomain.empty()) RecordIpDomainMapping(net_ip, queryDomain);
    }
    return ips;
}

int WINAPI hook_recvfrom(SOCKET s, char* buf, int len, int flags,
    struct sockaddr* from, int* fromlen) {
    if (!g_Initialized) return real_recvfrom(s, buf, len, flags, from, fromlen);
    int ret = real_recvfrom(s, buf, len, flags, from, fromlen);
    if (ret > 0 && from && fromlen && *fromlen >= sizeof(sockaddr_in)) {
        sockaddr_in* f = (sockaddr_in*)from;
        int dnsProxyPort;
        std::string dnsIP;
        int dnsPort;
        {
            std::lock_guard<std::mutex> lock(g_ConfigMutex);
            dnsProxyPort = g_Config.DnsProxyPort;
            dnsIP = g_Config.DnsIP;
            dnsPort = g_Config.DnsPort;
        }
        if (f->sin_family == AF_INET &&
            f->sin_addr.s_addr == inet_addr("127.0.0.1") && dnsProxyPort > 0 &&
            ntohs(f->sin_port) == dnsProxyPort) {
            f->sin_addr.s_addr = inet_addr(dnsIP.c_str());
            f->sin_port = htons(dnsPort);

            std::string ips = CollectDnsAnswersForLog(buf, (ret < len) ? ret : len);
            NetLog("[DNS] hook_recvfrom: Translated 127.0.0.1:%d -> %s:%d (len: "
                "%d) A_Records: [%s]",
                dnsProxyPort, dnsIP.c_str(), dnsPort, ret, ips.c_str());
            return ret;
        }
    }
    if (ret > 0) {
        UnwrapSocks5UdpPacketIfFromRelay(s, from, fromlen ? *fromlen : 0, buf, ret, from, fromlen);
    }
    return ret;
}

int WINAPI hook_WSARecvFrom(
    SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount,
    LPDWORD lpNumberOfBytesRecvd, LPDWORD lpFlags, struct sockaddr* lpFrom,
    LPINT lpFromlen, LPWSAOVERLAPPED lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    if (!g_Initialized) return real_WSARecvFrom(s, lpBuffers, dwBufferCount, lpNumberOfBytesRecvd, lpFlags, lpFrom, lpFromlen, lpOverlapped, lpCompletionRoutine);
    int ret = real_WSARecvFrom(s, lpBuffers, dwBufferCount, lpNumberOfBytesRecvd,
        lpFlags, lpFrom, lpFromlen, lpOverlapped,
        lpCompletionRoutine);
    if (ret == 0 && lpFrom && lpFromlen && *lpFromlen >= sizeof(sockaddr_in)) {
        sockaddr_in* f = (sockaddr_in*)lpFrom;
        int dnsProxyPort;
        std::string dnsIP;
        int dnsPort;
        {
            std::lock_guard<std::mutex> lock(g_ConfigMutex);
            dnsProxyPort = g_Config.DnsProxyPort;
            dnsIP = g_Config.DnsIP;
            dnsPort = g_Config.DnsPort;
        }
        if (f->sin_family == AF_INET &&
            f->sin_addr.s_addr == inet_addr("127.0.0.1") && dnsProxyPort > 0 &&
            ntohs(f->sin_port) == dnsProxyPort) {
            f->sin_addr.s_addr = inet_addr(dnsIP.c_str());
            f->sin_port = htons(dnsPort);
            DWORD bytes = lpNumberOfBytesRecvd ? *lpNumberOfBytesRecvd : 0;

            std::string ips = "";
            if (dwBufferCount > 0 && lpBuffers && lpBuffers[0].buf) {
                // Only the first WSABUF is parsed; never read past its length.
                DWORD usable = (bytes < lpBuffers[0].len) ? bytes : lpBuffers[0].len;
                ips = CollectDnsAnswersForLog(lpBuffers[0].buf, (int)usable);
            }
            NetLog("[DNS] hook_WSARecvFrom: Translated 127.0.0.1:%d -> %s:%d "
                "(len: %d) A_Records: [%s]",
                dnsProxyPort, dnsIP.c_str(), dnsPort, bytes, ips.c_str());
            return ret;
        }
    }
    if (ret == 0 && lpNumberOfBytesRecvd && *lpNumberOfBytesRecvd > 0) {
        UnwrapSocks5UdpWsaBufIfFromRelay(s, lpFrom, lpFromlen ? *lpFromlen : 0, lpBuffers, dwBufferCount, *lpNumberOfBytesRecvd, lpFrom, lpFromlen);
    }
    return ret;
}

int WINAPI hook_closesocket(SOCKET s) {
    if (!g_Initialized) return real_closesocket ? real_closesocket(s) : 0;
    // Clear Ghost state before the real close so a reused handle value can
    // never inherit a Pending/Proxied/Blocked entry from the previous socket.
    CloseProxySocketState(s);
    return real_closesocket(s);
}

int WINAPI hook_WSAIoctl(SOCKET s, DWORD dwIoControlCode, LPVOID lpvInBuffer, DWORD cbInBuffer, LPVOID lpvOutBuffer, DWORD cbOutBuffer, LPDWORD lpcbBytesReturned, LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    if (!real_WSAIoctl) return SOCKET_ERROR;
    int ret = real_WSAIoctl(s, dwIoControlCode, lpvInBuffer, cbInBuffer, lpvOutBuffer, cbOutBuffer, lpcbBytesReturned, lpOverlapped, lpCompletionRoutine);

    if (ret == 0 && dwIoControlCode == SIO_GET_EXTENSION_FUNCTION_POINTER && lpvInBuffer && cbInBuffer >= sizeof(GUID)) {
        GUID* g = (GUID*)lpvInBuffer;
        GUID gConnectEx = WSAID_CONNECTEX;
        if (memcmp(g, &gConnectEx, sizeof(GUID)) == 0 && lpvOutBuffer && cbOutBuffer >= sizeof(void*)) {
            void* pCE = *(void**)lpvOutBuffer;
            if (pCE && pCE != (void*)hook_ConnectEx) {
                if (MH_CreateHook(pCE, (void*)hook_ConnectEx, (void**)&real_ConnectEx) == MH_OK) {
                    MH_EnableHook(pCE);
                    *(void**)lpvOutBuffer = (void*)hook_ConnectEx;
                    NetLog("[Init] ConnectEx lazily hooked via WSAIoctl.");
                }
            }
        }
    }
    return ret;
}

// ============================================================================
// InstallSocketHooks: register all socket-related MinHook hooks
// ============================================================================
void InstallSocketHooks() {
    // connect/ConnectEx hooks
    MH_CreateHook((void*)real_connect, (void*)hook_connect, (void**)&real_connect);
    if (real_WSAConnect) MH_CreateHook((void*)real_WSAConnect, (void*)hook_WSAConnect, (void**)&real_WSAConnect);

    // send/recv hooks
    MH_CreateHook((void*)real_send, (void*)hook_send, (void**)&real_send);
    MH_CreateHook((void*)real_recv, (void*)hook_recv, (void**)&real_recv);
    if (real_WSASend) MH_CreateHook((void*)real_WSASend, (void*)hook_WSASend, (void**)&real_WSASend);
    if (real_WSARecv) MH_CreateHook((void*)real_WSARecv, (void*)hook_WSARecv, (void**)&real_WSARecv);

    // sendto/recvfrom hooks
    MH_CreateHook((void*)real_sendto, (void*)hook_sendto, (void**)&real_sendto);
    MH_CreateHook((void*)real_WSASendTo, (void*)hook_WSASendTo, (void**)&real_WSASendTo);
    if (real_recvfrom) MH_CreateHook((void*)real_recvfrom, (void*)hook_recvfrom, (void**)&real_recvfrom);
    if (real_WSARecvFrom) MH_CreateHook((void*)real_WSARecvFrom, (void*)hook_WSARecvFrom, (void**)&real_WSARecvFrom);

    // close hook
    if (real_closesocket) MH_CreateHook((void*)real_closesocket, (void*)hook_closesocket, (void**)&real_closesocket);

    // WSAIoctl (for lazy ConnectEx hook)
    if (real_WSAIoctl) MH_CreateHook((void*)real_WSAIoctl, (void*)hook_WSAIoctl, (void**)&real_WSAIoctl);
}
