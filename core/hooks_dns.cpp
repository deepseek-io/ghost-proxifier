#include "globals.h"

// ============================================================================
// DNS Hook Implementations
// ============================================================================

// --- Names that must always be resolved by the system resolver ---
// Single-label names (localhost, wpad, NetBIOS hosts), local-only suffixes and
// IPv6 literals (inet_addr() only recognises IPv4 literals) never go to the
// proxy DNS and are never subject to the dot-mode leak protection below.
static bool IsLocalOnlyName(const std::string& d) {
    if (d.empty()) return true;
    if (d.find(':') != std::string::npos) return true;   // IPv6 literal
    if (d.find('.') == std::string::npos) return true;   // single label
    std::string l = d;
    for (char& c : l) c = (char)tolower((unsigned char)c);
    static const char* kLocalSuffixes[] = {
        ".local", ".localhost", ".localdomain", ".lan", ".home.arpa", ".internal"
    };
    for (const char* suf : kLocalSuffixes) {
        size_t n = strlen(suf);
        if (l.size() >= n && l.compare(l.size() - n, n, suf) == 0) return true;
    }
    return false;
}

// C-17: in dot mode a failed proxy lookup used to fall back silently to the
// system resolver, leaking the query outside the proxy. Fall back only when no
// proxy is in use (Direct node) or for local-only names; otherwise fail closed.
static bool AllowSystemDnsFallback(const std::string& dnsMode, const std::string& domain) {
    if (dnsMode != "dot") return true;
    if (IsLocalOnlyName(domain)) return true;
    std::lock_guard<std::mutex> lock(g_ConfigMutex);
    return g_Config.NodeName == "Direct";
}

// C-16: fake records must be Answer-section records with the right charset.
// The owner name lives in the same LocalAlloc block (no FREE_OWNER flag), so
// DnsFree/DnsRecordListFree releases everything with a single LocalFree.
static PDNS_RECORD MakeFakeARecordW(PCWSTR name, DWORD ip_net) {
    size_t nameBytes = (wcslen(name) + 1) * sizeof(WCHAR);
    DNS_RECORDW* rec = (DNS_RECORDW*)LocalAlloc(LPTR, sizeof(DNS_RECORDW) + nameBytes);
    if (!rec) return NULL;
    rec->pNext = NULL;
    rec->pName = (PWSTR)((BYTE*)rec + sizeof(DNS_RECORDW));
    memcpy(rec->pName, name, nameBytes);
    rec->wType = DNS_TYPE_A;
    rec->wDataLength = sizeof(DNS_A_DATA);
    rec->Flags.DW = 0;
    rec->Flags.S.Section = DnsSectionAnswer;
    rec->Flags.S.CharSet = DnsCharSetUnicode;
    rec->dwTtl = 300;
    rec->dwReserved = 0;
    rec->Data.A.IpAddress = ip_net;
    return (PDNS_RECORD)rec;
}

static PDNS_RECORD MakeFakeARecordA(PCSTR name, DWORD ip_net) {
    size_t nameBytes = strlen(name) + 1;
    DNS_RECORDA* rec = (DNS_RECORDA*)LocalAlloc(LPTR, sizeof(DNS_RECORDA) + nameBytes);
    if (!rec) return NULL;
    rec->pNext = NULL;
    rec->pName = (PSTR)((BYTE*)rec + sizeof(DNS_RECORDA));
    memcpy(rec->pName, name, nameBytes);
    rec->wType = DNS_TYPE_A;
    rec->wDataLength = sizeof(DNS_A_DATA);
    rec->Flags.DW = 0;
    rec->Flags.S.Section = DnsSectionAnswer;
    rec->Flags.S.CharSet = DnsCharSetAnsi;
    rec->dwTtl = 300;
    rec->dwReserved = 0;
    rec->Data.A.IpAddress = ip_net;
    return (PDNS_RECORD)rec;
}

INT WSAAPI hook_getaddrinfo(PCSTR pNodeName, PCSTR pServiceName, const ADDRINFOA* pHints, PADDRINFOA* ppResult) {
    if (!g_Initialized) return real_getaddrinfo(pNodeName, pServiceName, pHints, ppResult);
    PerformLazyInitialization();
    // DIAGNOSTIC: always log domain resolution to confirm hook is active
    if (pNodeName && inet_addr(pNodeName) == INADDR_NONE) {
        //NetLog("[DNS-HOOK] getaddrinfo(%s) called, dnsMode=%s", pNodeName, g_Config.DnsMode.c_str());
    }
    // If numeric-host-only validation is requested or input is NULL/IP, let
    // the system resolver validate/convert without resolving DNS names.
    if (!pNodeName || (pHints && (pHints->ai_flags & AI_NUMERICHOST)) ||
        inet_addr(pNodeName) != INADDR_NONE) {
        return real_getaddrinfo(pNodeName, pServiceName, pHints, ppResult);
    }
    std::string domain = pNodeName;
    if (!domain.empty() && domain.back() == '.') domain.pop_back();
    if (ShouldDnsBypassForDomain(domain)) {
        return real_getaddrinfo(pNodeName, pServiceName, pHints, ppResult);
    }
    std::string dnsMode;
    {
        std::lock_guard<std::mutex> lock(g_ConfigMutex);
        dnsMode = g_Config.DnsMode;
    }
    std::vector<DWORD> ips = (dnsMode == "dot" && !IsLocalOnlyName(domain)) ? ProxyDnsResolve(domain.c_str()) : std::vector<DWORD>();
    if (!ips.empty()) {
        // Use first resolved IP to call real function (no actual DNS happens)
        struct in_addr first_addr;
        first_addr.s_addr = ips[0];
        char ip_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &first_addr, ip_str, INET_ADDRSTRLEN);
        // Record all IP-domain mappings
        std::string all_ips;
        for (DWORD ip : ips) {
            RecordIpDomainMapping(ip, domain);
            struct in_addr a; a.s_addr = ip;
            char s[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &a, s, INET_ADDRSTRLEN);
            if (!all_ips.empty()) all_ips += ", ";
            all_ips += s;
        }
        return real_getaddrinfo(ip_str, pServiceName, pHints, ppResult);
    }
    // Fallback to system resolver if proxy DNS fails
    if (!AllowSystemDnsFallback(dnsMode, domain)) {
        NetLog("[DNS-Proxy] getaddrinfo: proxy DNS failed for %s; system DNS fallback refused (leak protection)", pNodeName);
        WSASetLastError(WSAHOST_NOT_FOUND);
        return WSAHOST_NOT_FOUND;
    }
    NetLog("[DNS-Proxy] getaddrinfo: proxy DNS failed for %s, fallback", pNodeName);
    INT ret = real_getaddrinfo(pNodeName, pServiceName, pHints, ppResult);
    if (ret == 0 && ppResult && *ppResult) {
        for (ADDRINFOA* ptr = *ppResult; ptr != NULL; ptr = ptr->ai_next) {
            if (ptr->ai_family == AF_INET) {
                sockaddr_in* ipv4 = (sockaddr_in*)ptr->ai_addr;
                RecordIpDomainMapping(ipv4->sin_addr.s_addr, domain);
            }
        }
    }
    return ret;
}

INT WSAAPI hook_GetAddrInfoW(PCWSTR pNodeName, PCWSTR pServiceName, const ADDRINFOW* pHints, PADDRINFOW* ppResult) {
    if (!g_Initialized) return real_GetAddrInfoW(pNodeName, pServiceName, pHints, ppResult);
    PerformLazyInitialization();
    if (!pNodeName || (pHints && (pHints->ai_flags & AI_NUMERICHOST))) {
        return real_GetAddrInfoW(pNodeName, pServiceName, pHints, ppResult);
    }
    char ascii_node[1024] = { 0 };
    WideCharToMultiByte(CP_UTF8, 0, pNodeName, -1, ascii_node, sizeof(ascii_node), NULL, NULL);
    //NetLog("[DNS-HOOK] GetAddrInfoW(%s) called, dnsMode=%s", ascii_node, g_Config.DnsMode.c_str());
    // If already an IP address, pass through
    if (inet_addr(ascii_node) != INADDR_NONE) {
        return real_GetAddrInfoW(pNodeName, pServiceName, pHints, ppResult);
    }
    std::string domain = ascii_node;
    if (!domain.empty() && domain.back() == '.') domain.pop_back();
    if (ShouldDnsBypassForDomain(domain)) {
        return real_GetAddrInfoW(pNodeName, pServiceName, pHints, ppResult);
    }
    std::string dnsMode;
    {
        std::lock_guard<std::mutex> lock(g_ConfigMutex);
        dnsMode = g_Config.DnsMode;
    }
    std::vector<DWORD> ips = (dnsMode == "dot" && !IsLocalOnlyName(domain)) ? ProxyDnsResolve(domain.c_str()) : std::vector<DWORD>();
    if (!ips.empty()) {
        struct in_addr first_addr;
        first_addr.s_addr = ips[0];
        char ip_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &first_addr, ip_str, INET_ADDRSTRLEN);
        // Record all IP-domain mappings
        std::string all_ips;
        for (DWORD ip : ips) {
            RecordIpDomainMapping(ip, domain);
            struct in_addr a; a.s_addr = ip;
            char s[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &a, s, INET_ADDRSTRLEN);
            if (!all_ips.empty()) all_ips += ", ";
            all_ips += s;
        }
        // Convert IP string to wide and call real function
        wchar_t wip[INET_ADDRSTRLEN];
        MultiByteToWideChar(CP_UTF8, 0, ip_str, -1, wip, INET_ADDRSTRLEN);
        return real_GetAddrInfoW(wip, pServiceName, pHints, ppResult);
    }
    // Fallback to system resolver
    if (!AllowSystemDnsFallback(dnsMode, domain)) {
        NetLog("[DNS-Proxy] GetAddrInfoW: proxy DNS failed for %s; system DNS fallback refused (leak protection)", ascii_node);
        WSASetLastError(WSAHOST_NOT_FOUND);
        return WSAHOST_NOT_FOUND;
    }
    NetLog("[DNS-Proxy] GetAddrInfoW: proxy DNS failed for %s, fallback", ascii_node);
    INT ret = real_GetAddrInfoW(pNodeName, pServiceName, pHints, ppResult);
    if (ret == 0 && ppResult && *ppResult) {
        for (ADDRINFOW* ptr = *ppResult; ptr != NULL; ptr = ptr->ai_next) {
            if (ptr->ai_family == AF_INET) {
                sockaddr_in* ipv4 = (sockaddr_in*)ptr->ai_addr;
                RecordIpDomainMapping(ipv4->sin_addr.s_addr, domain);
            }
        }
    }
    return ret;
}

struct hostent* WSAAPI hook_gethostbyname(const char* name) {
    if (!g_Initialized) return real_gethostbyname(name);
    if (!name || inet_addr(name) != INADDR_NONE) {
        return real_gethostbyname(name);
    }
    std::string domain = name;
    if (!domain.empty() && domain.back() == '.') domain.pop_back();
    if (ShouldDnsBypassForDomain(domain)) {
        return real_gethostbyname(name);
    }
    std::string dnsMode;
    {
        std::lock_guard<std::mutex> lock(g_ConfigMutex);
        dnsMode = g_Config.DnsMode;
    }
    //NetLog("[DNS-HOOK] gethostbyname(%s) called, dnsMode=%s", name, dnsMode.c_str());
    std::vector<DWORD> ips = (dnsMode == "dot" && !IsLocalOnlyName(domain)) ? ProxyDnsResolve(domain.c_str()) : std::vector<DWORD>();
    if (!ips.empty()) {
        // Record all IP-domain mappings
        std::string all_ips;
        for (DWORD ip : ips) {
            RecordIpDomainMapping(ip, domain);
            struct in_addr a; a.s_addr = ip;
            char s[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &a, s, INET_ADDRSTRLEN);
            if (!all_ips.empty()) all_ips += ", ";
            all_ips += s;
        }
        // Call real function with IP string to get properly allocated hostent
        struct in_addr first_addr;
        first_addr.s_addr = ips[0];
        char ip_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &first_addr, ip_str, INET_ADDRSTRLEN);
        return real_gethostbyname(ip_str);
    }
    // Fallback to system resolver
    if (!AllowSystemDnsFallback(dnsMode, domain)) {
        NetLog("[DNS-Proxy] gethostbyname: proxy DNS failed for %s; system DNS fallback refused (leak protection)", name);
        WSASetLastError(WSAHOST_NOT_FOUND);
        return NULL;
    }
    NetLog("[DNS-Proxy] gethostbyname: proxy DNS failed for %s, fallback", name);
    struct hostent* ret = real_gethostbyname(name);
    if (ret) {
        for (int i = 0; ret->h_addr_list[i] != 0; ++i) {
            struct in_addr addr;
            memcpy(&addr, ret->h_addr_list[i], sizeof(struct in_addr));
            RecordIpDomainMapping(addr.s_addr, domain);
        }
    }
    return ret;
}

// --- GetAddrInfoExW hook (async DNS API, used by libcurl AsynchDNS) ---
INT WSAAPI hook_GetAddrInfoExW(PCWSTR pName, PCWSTR pServiceName, DWORD dwNameSpace,
    LPGUID lpNspId, const ADDRINFOEXW* pHints, PADDRINFOEXW* ppResult,
    struct timeval* timeout, LPOVERLAPPED lpOverlapped,
    LPLOOKUPSERVICE_COMPLETION_ROUTINE lpCompletionRoutine, LPHANDLE lpNameHandle)
{
    if (!g_Initialized)
        return real_GetAddrInfoExW(pName, pServiceName, dwNameSpace, lpNspId, pHints, ppResult,
                                   timeout, lpOverlapped, lpCompletionRoutine, lpNameHandle);
    PerformLazyInitialization();

    // Pass through if no name, AI_NUMERICHOST, or already an IP
    if (!pName || (pHints && (pHints->ai_flags & AI_NUMERICHOST))) {
        return real_GetAddrInfoExW(pName, pServiceName, dwNameSpace, lpNspId, pHints, ppResult,
                                   timeout, lpOverlapped, lpCompletionRoutine, lpNameHandle);
    }
    char ascii_node[1024] = { 0 };
    WideCharToMultiByte(CP_UTF8, 0, pName, -1, ascii_node, sizeof(ascii_node), NULL, NULL);
    //NetLog("[DNS-HOOK] GetAddrInfoExW(%s) called, dnsMode=%s", ascii_node, g_Config.DnsMode.c_str());

    if (inet_addr(ascii_node) != INADDR_NONE) {
        return real_GetAddrInfoExW(pName, pServiceName, dwNameSpace, lpNspId, pHints, ppResult,
                                   timeout, lpOverlapped, lpCompletionRoutine, lpNameHandle);
    }

    std::string domain = ascii_node;
    if (!domain.empty() && domain.back() == '.') domain.pop_back();
    if (ShouldDnsBypassForDomain(domain)) {
        return real_GetAddrInfoExW(pName, pServiceName, dwNameSpace, lpNspId, pHints, ppResult,
                                   timeout, lpOverlapped, lpCompletionRoutine, lpNameHandle);
    }
    std::string dnsMode;
    {
        std::lock_guard<std::mutex> lock(g_ConfigMutex);
        dnsMode = g_Config.DnsMode;
    }

    std::vector<DWORD> ips = (dnsMode == "dot" && !IsLocalOnlyName(domain)) ? ProxyDnsResolve(domain.c_str()) : std::vector<DWORD>();
    if (!ips.empty()) {
        struct in_addr first_addr;
        first_addr.s_addr = ips[0];
        char ip_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &first_addr, ip_str, INET_ADDRSTRLEN);
        // Record all IP-domain mappings
        std::string all_ips;
        for (DWORD ip : ips) {
            RecordIpDomainMapping(ip, domain);
            struct in_addr a; a.s_addr = ip;
            char s[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &a, s, INET_ADDRSTRLEN);
            if (!all_ips.empty()) all_ips += ", ";
            all_ips += s;
        }
        // Convert IP string to wide and call real function
        wchar_t wip[INET_ADDRSTRLEN];
        MultiByteToWideChar(CP_UTF8, 0, ip_str, -1, wip, INET_ADDRSTRLEN);
        return real_GetAddrInfoExW(wip, pServiceName, dwNameSpace, lpNspId, pHints, ppResult,
                                   timeout, lpOverlapped, lpCompletionRoutine, lpNameHandle);
    }
    // Fallback to system resolver
    if (!AllowSystemDnsFallback(dnsMode, domain)) {
        NetLog("[DNS-Proxy] GetAddrInfoExW: proxy DNS failed for %s; system DNS fallback refused (leak protection)", ascii_node);
        WSASetLastError(WSAHOST_NOT_FOUND);
        return WSAHOST_NOT_FOUND;
    }
    NetLog("[DNS-Proxy] GetAddrInfoExW: proxy DNS failed for %s, fallback", ascii_node);
    INT ret = real_GetAddrInfoExW(pName, pServiceName, dwNameSpace, lpNspId, pHints, ppResult,
                                  timeout, lpOverlapped, lpCompletionRoutine, lpNameHandle);
    if (ret == 0 && ppResult && *ppResult) {
        for (ADDRINFOEXW* ptr = *ppResult; ptr != NULL; ptr = ptr->ai_next) {
            if (ptr->ai_family == AF_INET) {
                sockaddr_in* ipv4 = (sockaddr_in*)ptr->ai_addr;
                RecordIpDomainMapping(ipv4->sin_addr.s_addr, domain);
            }
        }
    }
    return ret;
}

// --- DnsQuery_W hook (Cygwin/MSYS2 getaddrinfo(3) internally calls this) ---
DNS_STATUS WINAPI hook_DnsQuery_W(PCWSTR pszName, WORD wType, DWORD Options,
    PIP4_ARRAY pExtra, PDNS_RECORD* ppQueryResults, PVOID* pReserved)
{
    if (!g_Initialized)
        return real_DnsQuery_W(pszName, wType, Options, pExtra, ppQueryResults, pReserved);
    PerformLazyInitialization();

    // Only intercept A / AAAA queries for domain names
    if (!pszName || (wType != DNS_TYPE_A && wType != DNS_TYPE_AAAA)) {
        return real_DnsQuery_W(pszName, wType, Options, pExtra, ppQueryResults, pReserved);
    }

    char ascii_node[1024] = { 0 };
    WideCharToMultiByte(CP_UTF8, 0, pszName, -1, ascii_node, sizeof(ascii_node), NULL, NULL);
    //NetLog("[DNS-HOOK] DnsQuery_W(%s, type=%d) called, dnsMode=%s", ascii_node, (int)wType, g_Config.DnsMode.c_str());

    if (inet_addr(ascii_node) != INADDR_NONE) {
        return real_DnsQuery_W(pszName, wType, Options, pExtra, ppQueryResults, pReserved);
    }

    std::string domain = ascii_node;
    if (!domain.empty() && domain.back() == '.') domain.pop_back();
    std::string dnsMode;
    {
        std::lock_guard<std::mutex> lock(g_ConfigMutex);
        dnsMode = g_Config.DnsMode;
    }

    std::vector<DWORD> ips = (dnsMode == "dot" && !IsLocalOnlyName(domain)) ? ProxyDnsResolve(domain.c_str()) : std::vector<DWORD>();
    if (!ips.empty()) {
        // Record IP-domain mappings
        std::string all_ips;
        for (DWORD ip : ips) {
            RecordIpDomainMapping(ip, domain);
            struct in_addr a; a.s_addr = ip;
            char s[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &a, s, INET_ADDRSTRLEN);
            if (!all_ips.empty()) all_ips += ", ";
            all_ips += s;
        }
        // C-16: the proxy DNS only yields IPv4. Answering an AAAA query with an
        // A record breaks callers; report "no AAAA records" so they use A.
        if (wType == DNS_TYPE_AAAA) {
            if (ppQueryResults) *ppQueryResults = NULL;
            return DNS_INFO_NO_RECORDS;
        }
        // Construct a fake DNS_RECORD for the resolved IP.
        // Use LocalAlloc so DnsFree can free it later (DnsApi uses LocalAlloc internally).
        PDNS_RECORD rec = MakeFakeARecordW(pszName, ips[0]);
        if (rec && ppQueryResults) {
            *ppQueryResults = rec;
            return ERROR_SUCCESS;
        }
        if (rec) LocalFree(rec);
        // If allocation failed, fall through to real query
    }
    // Fallback to system resolver
    if (!AllowSystemDnsFallback(dnsMode, domain)) {
        NetLog("[DNS-Proxy] DnsQuery_W: proxy DNS failed for %s; system DNS fallback refused (leak protection)", ascii_node);
        if (ppQueryResults) *ppQueryResults = NULL;
        return DNS_ERROR_RCODE_NAME_ERROR;
    }
    NetLog("[DNS-Proxy] DnsQuery_W: proxy DNS failed for %s, fallback", ascii_node);
    DNS_STATUS ret = real_DnsQuery_W(pszName, wType, Options, pExtra, ppQueryResults, pReserved);
    if (ret == ERROR_SUCCESS && ppQueryResults && *ppQueryResults) {
        for (DNS_RECORDW* r = (DNS_RECORDW*)(*ppQueryResults); r; r = r->pNext) {
            if (r->wType == DNS_TYPE_A) {
                RecordIpDomainMapping(r->Data.A.IpAddress, domain);
            }
        }
    }
    return ret;
}

// --- DnsQuery_A hook (ANSI version, same logic as DnsQuery_W) ---
DNS_STATUS WINAPI hook_DnsQuery_A(PCSTR pszName, WORD wType, DWORD Options,
    PIP4_ARRAY pExtra, PDNS_RECORD* ppQueryResults, PVOID* pReserved)
{
    if (!g_Initialized)
        return real_DnsQuery_A(pszName, wType, Options, pExtra, ppQueryResults, pReserved);
    PerformLazyInitialization();

    // Only intercept A / AAAA queries for domain names
    if (!pszName || (wType != DNS_TYPE_A && wType != DNS_TYPE_AAAA)) {
        return real_DnsQuery_A(pszName, wType, Options, pExtra, ppQueryResults, pReserved);
    }

    //NetLog("[DNS-HOOK] DnsQuery_A(%s, type=%d) called, dnsMode=%s", pszName, (int)wType, g_Config.DnsMode.c_str());

    if (inet_addr(pszName) != INADDR_NONE) {
        return real_DnsQuery_A(pszName, wType, Options, pExtra, ppQueryResults, pReserved);
    }

    std::string domain = pszName;
    if (!domain.empty() && domain.back() == '.') domain.pop_back();
    std::string dnsMode;
    {
        std::lock_guard<std::mutex> lock(g_ConfigMutex);
        dnsMode = g_Config.DnsMode;
    }

    std::vector<DWORD> ips = (dnsMode == "dot" && !IsLocalOnlyName(domain)) ? ProxyDnsResolve(domain.c_str()) : std::vector<DWORD>();
    if (!ips.empty()) {
        std::string all_ips;
        for (DWORD ip : ips) {
            RecordIpDomainMapping(ip, domain);
            struct in_addr a; a.s_addr = ip;
            char s[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &a, s, INET_ADDRSTRLEN);
            if (!all_ips.empty()) all_ips += ", ";
            all_ips += s;
        }
        // C-16: no IPv4->AAAA downgrade; see DnsQuery_W.
        if (wType == DNS_TYPE_AAAA) {
            if (ppQueryResults) *ppQueryResults = NULL;
            return DNS_INFO_NO_RECORDS;
        }
        // DnsQuery_A results are DNS_RECORDA with an ANSI owner name.
        PDNS_RECORD rec = MakeFakeARecordA(pszName, ips[0]);
        if (rec && ppQueryResults) {
            *ppQueryResults = rec;
            return ERROR_SUCCESS;
        }
        if (rec) LocalFree(rec);
    }
    // Fallback
    if (!AllowSystemDnsFallback(dnsMode, domain)) {
        NetLog("[DNS-Proxy] DnsQuery_A: proxy DNS failed for %s; system DNS fallback refused (leak protection)", pszName);
        if (ppQueryResults) *ppQueryResults = NULL;
        return DNS_ERROR_RCODE_NAME_ERROR;
    }
    NetLog("[DNS-Proxy] DnsQuery_A: proxy DNS failed for %s, fallback", pszName);
    DNS_STATUS ret = real_DnsQuery_A(pszName, wType, Options, pExtra, ppQueryResults, pReserved);
    if (ret == ERROR_SUCCESS && ppQueryResults && *ppQueryResults) {
        for (DNS_RECORDW* r = (DNS_RECORDW*)(*ppQueryResults); r; r = r->pNext) {
            if (r->wType == DNS_TYPE_A) {
                RecordIpDomainMapping(r->Data.A.IpAddress, domain);
            }
        }
    }
    return ret;
}

// --- DnsQueryEx hook (Windows 8+ async DNS, preferred by modern Chromium) ---
DNS_STATUS WINAPI hook_DnsQueryEx(PDNS_QUERY_REQUEST pRequest, PDNS_QUERY_RESULT pResult, PVOID pCancelHandle) {
    if (!g_Initialized)
        return real_DnsQueryEx(pRequest, pResult, pCancelHandle);
    PerformLazyInitialization();

    if (!pRequest || !pResult || pRequest->Version < 1)
        return real_DnsQueryEx(pRequest, pResult, pCancelHandle);

    // Only intercept A / AAAA queries for domain names
    if (!pRequest->QueryName || (pRequest->QueryType != DNS_TYPE_A && pRequest->QueryType != DNS_TYPE_AAAA))
        return real_DnsQueryEx(pRequest, pResult, pCancelHandle);

    char ascii_node[1024] = { 0 };
    WideCharToMultiByte(CP_UTF8, 0, pRequest->QueryName, -1, ascii_node, sizeof(ascii_node), NULL, NULL);

    if (inet_addr(ascii_node) != INADDR_NONE)
        return real_DnsQueryEx(pRequest, pResult, pCancelHandle);

    std::string domain = ascii_node;
    if (!domain.empty() && domain.back() == '.') domain.pop_back();

    std::string dnsMode;
    {
        std::lock_guard<std::mutex> lock(g_ConfigMutex);
        dnsMode = g_Config.DnsMode;
    }

    std::vector<DWORD> ips = (dnsMode == "dot" && !IsLocalOnlyName(domain)) ? ProxyDnsResolve(domain.c_str()) : std::vector<DWORD>();
    if (!ips.empty()) {
        for (DWORD ip : ips) {
            RecordIpDomainMapping(ip, domain);
        }
        // C-16: no IPv4->AAAA downgrade; see DnsQuery_W.
        if (pRequest->QueryType == DNS_TYPE_AAAA) {
            pResult->QueryStatus = DNS_INFO_NO_RECORDS;
            pResult->QueryOptions = 0;
            pResult->pQueryRecords = NULL;
            return DNS_INFO_NO_RECORDS;
        }
        PDNS_RECORD rec = MakeFakeARecordW(pRequest->QueryName, ips[0]);
        if (rec) {
            pResult->QueryStatus = ERROR_SUCCESS;
            pResult->QueryOptions = 0;
            pResult->pQueryRecords = rec;
            return ERROR_SUCCESS;
        }
    }

    // Fallback to system resolver
    if (!AllowSystemDnsFallback(dnsMode, domain)) {
        NetLog("[DNS-Proxy] DnsQueryEx: proxy DNS failed for %s; system DNS fallback refused (leak protection)", ascii_node);
        pResult->QueryStatus = DNS_ERROR_RCODE_NAME_ERROR;
        pResult->QueryOptions = 0;
        pResult->pQueryRecords = NULL;
        return DNS_ERROR_RCODE_NAME_ERROR;
    }
    NetLog("[DNS-Proxy] DnsQueryEx: proxy DNS failed for %s, fallback", ascii_node);
    DNS_STATUS ret = real_DnsQueryEx(pRequest, pResult, pCancelHandle);
    if (ret == ERROR_SUCCESS && pResult && pResult->pQueryRecords) {
        for (DNS_RECORDW* r = (DNS_RECORDW*)pResult->pQueryRecords; r; r = r->pNext) {
            if (r->wType == DNS_TYPE_A) {
                RecordIpDomainMapping(r->Data.A.IpAddress, domain);
            }
        }
    }
    return ret;
}

// ============================================================================
// InstallDnsHooks: register all DNS-related MinHook hooks
// ============================================================================
void InstallDnsHooks() {
    if (real_getaddrinfo) MH_CreateHook((void*)real_getaddrinfo, (void*)hook_getaddrinfo, (void**)&real_getaddrinfo);
    if (real_GetAddrInfoW) MH_CreateHook((void*)real_GetAddrInfoW, (void*)hook_GetAddrInfoW, (void**)&real_GetAddrInfoW);
    if (real_gethostbyname) MH_CreateHook((void*)real_gethostbyname, (void*)hook_gethostbyname, (void**)&real_gethostbyname);
    if (real_GetAddrInfoExW) MH_CreateHook((void*)real_GetAddrInfoExW, (void*)hook_GetAddrInfoExW, (void**)&real_GetAddrInfoExW);
    if (real_DnsQuery_W) MH_CreateHook((void*)real_DnsQuery_W, (void*)hook_DnsQuery_W, (void**)&real_DnsQuery_W);
    if (real_DnsQuery_A) MH_CreateHook((void*)real_DnsQuery_A, (void*)hook_DnsQuery_A, (void**)&real_DnsQuery_A);
    if (real_DnsQueryEx) MH_CreateHook((void*)real_DnsQueryEx, (void*)hook_DnsQueryEx, (void**)&real_DnsQueryEx);
}
