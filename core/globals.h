#pragma once

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <fstream>
#include <stdarg.h>
#include <stdio.h>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <memory>
#include <condition_variable>
#include <mutex>
#include <atomic>
#include <algorithm>
#include <ctime>
#include <chrono>
#include <deque>
#include <new>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#include <iphlpapi.h>
#include <windns.h>
#include "MinHook.h"

// --- NT Definitions ---
typedef LONG NTSTATUS;
#ifndef NTAPI
#define NTAPI __stdcall
#endif

typedef int(WINAPI* connect_t)(SOCKET s, const sockaddr* name, int namelen);
typedef int(WINAPI* WSAConnect_t)(SOCKET s, const sockaddr* name, int namelen, LPWSABUF lpCallerData, LPWSABUF lpCalleeData, LPQOS lpSQOS, LPQOS lpGQOS);
typedef BOOL(PASCAL* ConnectEx_t)(SOCKET s, const struct sockaddr* name, int namelen, PVOID lpSendBuffer, DWORD dwSendDataLength, LPDWORD lpBytesSent, LPOVERLAPPED lpOverlapped);
typedef int(WINAPI* send_t)(SOCKET s, const char* buf, int len, int flags);
typedef int(WINAPI* recv_t)(SOCKET s, char* buf, int len, int flags);
typedef int(WINAPI* sendto_t)(SOCKET s, const char* buf, int len, int flags, const struct sockaddr* to, int tolen);
typedef int(WINAPI* WSASendTo_t)(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount, LPDWORD lpNumberOfBytesSent, DWORD dwFlags, const struct sockaddr* lpTo, int iTolen, LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);
typedef int(WINAPI* recvfrom_t)(SOCKET s, char* buf, int len, int flags, struct sockaddr* from, int* fromlen);
typedef int(WINAPI* WSARecvFrom_t)(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount, LPDWORD lpNumberOfBytesRecvd, LPDWORD lpFlags, struct sockaddr* lpFrom, LPINT lpFromlen, LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);
typedef int(WINAPI* WSASend_t)(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount, LPDWORD lpNumberOfBytesSent, DWORD dwFlags, LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);
typedef int(WINAPI* WSARecv_t)(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount, LPDWORD lpNumberOfBytesRecvd, LPDWORD lpFlags, LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);
typedef int(WINAPI* closesocket_t)(SOCKET s);
typedef INT(WSAAPI* getaddrinfo_t)(PCSTR, PCSTR, const ADDRINFOA*, PADDRINFOA*);
typedef INT(WSAAPI* GetAddrInfoW_t)(PCWSTR, PCWSTR, const ADDRINFOW*, PADDRINFOW*);
typedef struct hostent* (WSAAPI* gethostbyname_t)(const char*);
typedef int(WINAPI* WSAIoctl_t)(SOCKET s, DWORD dwIoControlCode, LPVOID lpvInBuffer, DWORD cbInBuffer, LPVOID lpvOutBuffer, DWORD cbOutBuffer, LPDWORD lpcbBytesReturned, LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);
typedef INT (WSAAPI* GetAddrInfoExW_t)(PCWSTR pName, PCWSTR pServiceName, DWORD dwNameSpace, LPGUID lpNspId, const ADDRINFOEXW* pHints, PADDRINFOEXW* ppResult, struct timeval* timeout, LPOVERLAPPED lpOverlapped, LPLOOKUPSERVICE_COMPLETION_ROUTINE lpCompletionRoutine, LPHANDLE lpNameHandle);
typedef DNS_STATUS (WINAPI* DnsQuery_W_t)(PCWSTR pszName, WORD wType, DWORD Options, PIP4_ARRAY pExtra, PDNS_RECORD* ppQueryResults, PVOID* pReserved);
typedef DNS_STATUS (WINAPI* DnsQuery_A_t)(PCSTR pszName, WORD wType, DWORD Options, PIP4_ARRAY pExtra, PDNS_RECORD* ppQueryResults, PVOID* pReserved);
typedef void (WINAPI* DnsFree_t)(PVOID pData, DNS_FREE_TYPE FreeType);
typedef DNS_STATUS (WINAPI* DnsQueryEx_t)(PDNS_QUERY_REQUEST pRequest, PDNS_QUERY_RESULT pResult, PVOID pCancelHandle);

// --- Shellcode byte arrays ---
extern const unsigned char kThreadCtxX64[];
extern const unsigned char kThreadCtxX86[];

// Shellcode offsets for x64
#define TC_X64_CODE_SIZE        0x57
#define TC_X64_OFF_ORIGENTRY    0x58
#define TC_X64_OFF_LLW          0x60
#define TC_X64_OFF_GPA          0x68
#define TC_X64_OFF_WFSO         0x70
#define TC_X64_OFF_HEVENT       0x78
#define TC_X64_OFF_GHOSTINIT    0x80
#define TC_X64_OFF_DLLPATH      0x8A

// --- Original function pointers (resolved in SetupThreadInternal) ---
extern connect_t                 real_connect;
extern WSAConnect_t              real_WSAConnect;
extern ConnectEx_t               real_ConnectEx;
extern send_t                    real_send;
extern recv_t                    real_recv;
extern sendto_t                  real_sendto;
extern WSASendTo_t               real_WSASendTo;
extern recvfrom_t                real_recvfrom;
extern WSARecvFrom_t             real_WSARecvFrom;
extern WSASend_t                 real_WSASend;
extern WSARecv_t                 real_WSARecv;
extern closesocket_t             real_closesocket;
extern getaddrinfo_t             real_getaddrinfo;
extern GetAddrInfoW_t            real_GetAddrInfoW;
extern gethostbyname_t           real_gethostbyname;
extern GetAddrInfoExW_t          real_GetAddrInfoExW;
extern DnsQuery_W_t              real_DnsQuery_W;
extern DnsQuery_A_t              real_DnsQuery_A;
extern DnsFree_t                 real_DnsFree;
extern DnsQueryEx_t              real_DnsQueryEx;
extern WSAIoctl_t                real_WSAIoctl;

// --- Global state ---
extern SOCKET g_DnsProxyUdpSocket;

// --- UDP Log Pipeline ---
extern SOCKET g_LogSocket;
extern DWORD  g_InjectTick;
extern int    g_LogPort;

extern std::unordered_map<DWORD, std::string> g_IpToDomainMap;
extern std::mutex g_IpMapMutex;

// --- Thread-safe Config ---
struct GlobalConfig {
    std::string NodeName = "Auto";
    std::string ProxyType = "HTTP"; // "HTTP" | "Mixed" | "SOCKS5"
    std::string ProxyIP = "127.0.0.1";
    int ProxyPort = 2080;
    std::string ProxyUser = "";
    std::string ProxyPass = "";
    std::string DnsIP = "8.8.8.8";
    int DnsPort = 53;
    std::string DnsMode = "system";
    int DnsProxyPort = 0;
    bool SyncHandshake = false;
    bool AutoTree = false; // smart mode: suspend + inject child processes before they run
    std::string UdpMode = "block_quic"; // "block_quic" | "socks5_udp" | "direct"
    std::vector<std::string> RouteProcesses;
    std::vector<std::string> DirectProcesses;
    std::vector<std::string> RouteDomains;
    std::vector<std::string> DirectDomains;
};
extern GlobalConfig g_Config;
extern std::mutex g_ConfigMutex;
extern char g_CurrentGuid[64];
extern time_t g_InjectTime;
extern HMODULE g_hDllModule;
extern std::atomic<bool> g_Initialized;
extern std::atomic<bool> g_HooksActive;   // C-06: false while ejected (deactivated in place)
extern std::atomic<bool> g_ProxyEngineInitialized;
extern std::mutex g_EngineInitMutex;
extern std::atomic<int> g_DnsProxyPort;

// --- Traffic stats (reported to CLI via UDP) ---
extern std::atomic<uint64_t> g_sentBytes;
extern std::atomic<uint64_t> g_recvBytes;
extern std::atomic<int> g_lastLatency;
extern std::atomic<int> g_activeConns;
extern SOCKET g_StatsSocket;
extern std::mutex g_StatsMutex;

// --- Proxy connection state (lazy handshake) ---
struct PendingProxy {
    std::string target_ip;
    int target_port;
    int target_family;
    std::string domain;
    std::vector<char> initial_data; // ConnectEx send buffer
};

// --- Per-socket proxy connection state ---
// Every socket whose connect was redirected to the upstream proxy is tracked
// from the moment of redirection until closesocket. I/O hooks consult this
// state machine instead of closing application-owned handles.
enum class ProxyConnState {
    Pending,      // connect redirected to proxy; handshake deferred until first I/O
    Handshaking,  // handshake in progress on one thread; other threads wait
    Proxied,      // tunnel established; I/O passes through
    Blocked,      // connection must be refused; handle stays open until app closes it
    Closed,       // closesocket observed; in-flight handshakes must abort
    Direct        // intentionally not proxied (Direct node, target is the proxy itself,
                  // or an inbound connection from accept); I/O passes through untouched
};

struct ProxyConnEntry {
    ProxyConnState state = ProxyConnState::Pending;
    PendingProxy pending;
    int blockedError = WSAECONNRESET;
    std::condition_variable cv;
};

extern std::unordered_map<SOCKET, std::shared_ptr<ProxyConnEntry>> g_ProxyConnStates;
extern std::mutex g_ProxyStateMutex;

enum class ProxyHandshakeResult {
    NotTracked, // socket has no Ghost connection state
    Proxied,    // tunnel ready; caller may pass I/O through
    Failed,     // I/O must be rejected; WSAGetLastError() is already set
    PassThrough // socket is tracked as Direct; caller performs real I/O without counting
};

// --- DNS over TCP Worker ---
struct DnsReq {
    sockaddr_in client_addr;
    int client_len;
    char buf[2048];
    int len;
};

// --- Proxy DNS Resolution ---
extern std::atomic<unsigned short> g_DnsTxId;

// --- DNS Cache (shared memory, cross-process) ---
#define SHARED_DNS_CACHE_ENTRIES 256
#define SHARED_DNS_CACHE_MAGIC   0x47444E54  // "DNSG" v2 — bumped for domain field
#define SHARED_DNS_CACHE_TTL_MS  1200000      // 20 minutes

struct SharedDnsCacheEntry {
    DWORD domain_hash;   // FNV-1a hash (0 = empty slot)
    DWORD ips[4];        // up to 4 IPv4 addresses (network byte order)
    DWORD expire_tick;   // GetTickCount() based expiration
    DWORD access_tick;   // for LRU eviction
    char  domain[48];    // domain name string (null-terminated, for dump tool readability)
};

struct SharedDnsCacheHeader {
    DWORD magic;
    DWORD entry_count;
    DWORD max_ttl_ms;
    DWORD padding;
};

extern HANDLE g_hSharedCacheMapping;
extern SharedDnsCacheEntry* g_pSharedCache;
extern HANDLE g_hSharedCacheMutex;
extern SharedDnsCacheHeader* g_pSharedHeader;

// --- Per-process DNS cache ---
struct DnsCacheEntry {
    std::vector<DWORD> ips;
    DWORD expire_tick;
};
extern std::unordered_map<std::string, DnsCacheEntry> g_DnsCache;
extern std::mutex g_DnsCacheMutex;

// --- DNS Connection Pool ---
#define DNS_POOL_MAX 16
#define DNS_POOL_IDLE_MS (60 * 1000)

struct DnsPoolConn {
    SOCKET sock;
    DWORD last_used;
};
extern std::vector<DnsPoolConn> g_DnsPool;
extern std::mutex g_DnsPoolMutex;

// ============================================================================
// Function declarations (cross-file usage)
// ============================================================================

// utils.cpp
void RecordIpDomainMapping(DWORD net_ip, const std::string& domain);
bool GetDomainByRealIp(DWORD net_ip, std::string& domain);
void NetLog(const char* format, ...);
void InitLogging();
DWORD GetParentProcessId();
bool ConnectWithTimeout(SOCKET s, const sockaddr* addr, int addrLen, DWORD timeoutMs);
bool SyncSend(SOCKET s, const char* buf, int len);
bool SyncRecvResponse(SOCKET s, std::string& resp);
bool IsKnownDoHServer(const char* ip, int port);
std::string GetDnsName(const char* buf, int& offset, int total_len);
bool ParseDnsResponse(const char* buf, int len, std::string* firstQuestion,
    std::vector<DWORD>* aRecords, std::vector<std::string>* aaaaRecords);
DWORD WINAPI StatsThread(LPVOID);

// config.cpp
void PerformLazyInitialization();
void PerformLazyInitializationInternal();
DWORD WINAPI DelayedInitThread(LPVOID);
void LoadConfigFromEnv();
void ScrubGhostEnvFromSelf();
std::vector<wchar_t> BuildChildEnvironmentBlock(const void* callerEnv, bool callerEnvIsUnicode);
bool IsCurrentProcessBypassed();
bool ShouldRouteDirect(const char* ipStr, const std::string& domain);
bool ShouldDnsBypassForDomain(const std::string& domain);

// proxy.cpp
bool PerformHttpConnect(SOCKET s, const char* ip_str, int port, int family, const std::string& domain);
bool HasActiveTrackedProxySocket(SOCKET s);
void RegisterPendingProxy(SOCKET s, PendingProxy&& pp);
void RemovePendingProxyOnConnectFailure(SOCKET s);
void RegisterDirectSocket(SOCKET s);
void RemoveDirectSocketOnConnectFailure(SOCKET s);
void ClearBlockedProxySocket(SOCKET s);
void CloseProxySocketState(SOCKET s);
void MarkQuicRejectedLogged(SOCKET s, bool& firstLog);
ProxyHandshakeResult EnsureProxyHandshake(SOCKET s);
void StartBackgroundHandshake(SOCKET s);

// UDP Associate (RFC 1928)
bool EnsureSocks5UdpAssociate(SOCKET s, sockaddr_storage& outRelay, int& outRelayLen);
bool RegisterUdpConnectedPeer(SOCKET s, const sockaddr* peer, int peerLen, const sockaddr_storage& relay, int relayLen);
bool GetUdpConnectedPeer(SOCKET s, sockaddr_storage& outPeer, int& outPeerLen, sockaddr_storage& outRelay, int& outRelayLen);
bool WrapSocks5UdpPacket(const sockaddr* to, int tolen, const char* payload, int len, std::vector<char>& outPacket);
bool UnwrapSocks5UdpPacketIfFromRelay(SOCKET s, const sockaddr* from, int fromlen, char* buf, int& inOutLen, sockaddr* outSrc, int* inOutFromLen);
bool UnwrapSocks5UdpWsaBufIfFromRelay(SOCKET s, const sockaddr* from, int fromlen, LPWSABUF lpBuffers, DWORD dwBufferCount, DWORD& inOutBytes, sockaddr* outSrc, int* inOutFromLen);
void CloseUdpAssoc(SOCKET s);

// dns.cpp
DWORD WINAPI DnsProxyThread(LPVOID p);
DWORD WINAPI DnsWorkerThread(LPVOID param);
int BuildDnsQuery(const char* domain, char* buf, int bufSize);
bool DnsQueryOnSocket(SOCKET s, const char* query, int qlen, std::vector<DWORD>& results);
std::vector<DWORD> ProxyDnsResolve(const char* domain);

// dns_cache.cpp
DWORD HashDomainForCache(const char* domain);
void InitSharedDnsCache();
bool SharedDnsCacheLookup(const char* domain, std::vector<DWORD>& results);
void SharedDnsCacheInsert(const char* domain, const std::vector<DWORD>& ips);

// dns_pool.cpp
SOCKET CreateDnsConn();
SOCKET AcquireDnsConn();
void ReleaseDnsConn(SOCKET s);

// injector.cpp
bool SetThreadContextInject(HANDLE hProcess, HANDLE hThread,
                            const std::wstring& fullDllPath,
                            bool isX86, HANDLE hEvent);
bool InjectDllW(HANDLE hProcess);

// hooks_socket.cpp
void InstallSocketHooks();

// hooks_process.cpp
void InstallProcessHooks();

// hooks_dns.cpp
void InstallDnsHooks();

// --- External hook functions (referenced by Install*Hooks and WSAIoctl) ---

// hooks_socket.cpp
BOOL PASCAL hook_ConnectEx(SOCKET s, const struct sockaddr* name, int namelen,
    PVOID lpSendBuffer, DWORD dwSendDataLength,
    LPDWORD lpBytesSent, LPOVERLAPPED lpOverlapped);
int WINAPI hook_WSAConnect(SOCKET s, const sockaddr* name, int namelen,
    LPWSABUF lpCallerData, LPWSABUF lpCalleeData,
    LPQOS lpSQOS, LPQOS lpGQOS);
int WINAPI hook_connect(SOCKET s, const sockaddr* name, int namelen);
int WINAPI hook_send(SOCKET s, const char* buf, int len, int flags);
int WINAPI hook_WSASend(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount,
    LPDWORD lpNumberOfBytesSent, DWORD dwFlags,
    LPWSAOVERLAPPED lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);
int WINAPI hook_recv(SOCKET s, char* buf, int len, int flags);
int WINAPI hook_WSARecv(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount,
    LPDWORD lpNumberOfBytesRecvd, LPDWORD lpFlags,
    LPWSAOVERLAPPED lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);
int WINAPI hook_sendto(SOCKET s, const char* buf, int len, int flags,
    const struct sockaddr* to, int tolen);
int WINAPI hook_WSASendTo(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount,
    LPDWORD lpNumberOfBytesSent, DWORD dwFlags, const struct sockaddr* lpTo,
    int iTolen, LPWSAOVERLAPPED lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);
int WINAPI hook_recvfrom(SOCKET s, char* buf, int len, int flags,
    struct sockaddr* from, int* fromlen);
int WINAPI hook_WSARecvFrom(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount,
    LPDWORD lpNumberOfBytesRecvd, LPDWORD lpFlags, struct sockaddr* lpFrom,
    LPINT lpFromlen, LPWSAOVERLAPPED lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);
int WINAPI hook_closesocket(SOCKET s);
int WINAPI hook_WSAIoctl(SOCKET s, DWORD dwIoControlCode, LPVOID lpvInBuffer,
    DWORD cbInBuffer, LPVOID lpvOutBuffer, DWORD cbOutBuffer,
    LPDWORD lpcbBytesReturned, LPWSAOVERLAPPED lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);

// hooks_dns.cpp
INT WSAAPI hook_getaddrinfo(PCSTR pNodeName, PCSTR pServiceName,
    const ADDRINFOA* pHints, PADDRINFOA* ppResult);
INT WSAAPI hook_GetAddrInfoW(PCWSTR pNodeName, PCWSTR pServiceName,
    const ADDRINFOW* pHints, PADDRINFOW* ppResult);
INT WSAAPI hook_GetAddrInfoExW(PCWSTR pName, PCWSTR pServiceName, DWORD dwNameSpace,
    LPGUID lpNspId, const ADDRINFOEXW* pHints, PADDRINFOEXW* ppResult,
    struct timeval* timeout, LPOVERLAPPED lpOverlapped,
    LPLOOKUPSERVICE_COMPLETION_ROUTINE lpCompletionRoutine, LPHANDLE lpNameHandle);
struct hostent* WSAAPI hook_gethostbyname(const char* name);
DNS_STATUS WINAPI hook_DnsQuery_W(PCWSTR pszName, WORD wType, DWORD Options,
    PIP4_ARRAY pExtra, PDNS_RECORD* ppQueryResults, PVOID* pReserved);
DNS_STATUS WINAPI hook_DnsQuery_A(PCSTR pszName, WORD wType, DWORD Options,
    PIP4_ARRAY pExtra, PDNS_RECORD* ppQueryResults, PVOID* pReserved);
DNS_STATUS WINAPI hook_DnsQueryEx(PDNS_QUERY_REQUEST pRequest, PDNS_QUERY_RESULT pResult, PVOID pCancelHandle);

