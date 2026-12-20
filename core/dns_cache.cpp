#include "globals.h"

// --- DNS Cache (shared memory, cross-process) globals ---
static HANDLE g_hSharedCacheMapping = NULL;
static SharedDnsCacheEntry* g_pSharedCache = NULL;
static HANDLE g_hSharedCacheMutex = NULL;
static SharedDnsCacheHeader* g_pSharedHeader = NULL;
static std::once_flag g_SharedCacheInitOnce;

// C-12(d): never block a resolving thread forever on a cross-process lock.
static const DWORD kSharedCacheLockTimeoutMs = 2000;

// --- Per-process DNS cache globals ---
std::unordered_map<std::string, DnsCacheEntry> g_DnsCache;
std::mutex g_DnsCacheMutex;

// FNV-1a hash — deterministic across processes
DWORD HashDomainForCache(const char* domain) {
    DWORD hash = 2166136261u;
    for (const char* p = domain; *p; p++) {
        hash ^= (unsigned char)(*p);
        hash *= 16777619u;
    }
    return hash ? hash : 1;  // 0 means "empty slot"
}

// WAIT_ABANDONED means the previous owner died while holding the lock; we
// still own it now. Entries are plain values, worst case one slot is stale.
static bool LockSharedCache() {
    DWORD w = WaitForSingleObject(g_hSharedCacheMutex, kSharedCacheLockTimeoutMs);
    return w == WAIT_OBJECT_0 || w == WAIT_ABANDONED;
}

// C-12(b): the 32-bit hash alone is not an identity. Domains that do not fit
// the fixed-size field are kept out of the shared cache (per-process cache only).
static bool DomainFitsSharedEntry(const char* domain) {
    return strlen(domain) < sizeof(((SharedDnsCacheEntry*)0)->domain);
}

static bool EntryMatches(const SharedDnsCacheEntry& e, DWORD hash, const char* domain) {
    return e.domain_hash == hash &&
        strncmp(e.domain, domain, sizeof(e.domain)) == 0;
}

// Shared memory layout:
//   [0]               SharedDnsCacheHeader
//   [sizeof(Header)]  SharedDnsCacheEntry[entry_count]
// g_pSharedCache points to the first entry (NOT the header).

static bool TryOpenSharedCache(const wchar_t* mutexName, const wchar_t* mappingName) {
    HANDLE hMutex = CreateMutexW(NULL, FALSE, mutexName);
    if (!hMutex) return false;
    DWORD w = WaitForSingleObject(hMutex, kSharedCacheLockTimeoutMs);
    if (w != WAIT_OBJECT_0 && w != WAIT_ABANDONED) {
        CloseHandle(hMutex);
        return false;
    }

    DWORD totalSize = sizeof(SharedDnsCacheHeader) + SHARED_DNS_CACHE_ENTRIES * sizeof(SharedDnsCacheEntry);
    HANDLE hMapping = CreateFileMappingW(
        INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, totalSize, mappingName);
    bool isFirst = (hMapping && GetLastError() != ERROR_ALREADY_EXISTS);
    BYTE* pBase = hMapping
        ? (BYTE*)MapViewOfFile(hMapping, FILE_MAP_ALL_ACCESS, 0, 0, totalSize)
        : NULL;

    SharedDnsCacheHeader* header = (SharedDnsCacheHeader*)pBase;
    bool ok = pBase != NULL;
    if (ok) {
        if (isFirst) {
            memset(pBase, 0, totalSize);
            header->magic       = SHARED_DNS_CACHE_MAGIC;
            header->entry_count = SHARED_DNS_CACHE_ENTRIES;
            header->max_ttl_ms  = SHARED_DNS_CACHE_TTL_MS;
        } else if (header->magic != SHARED_DNS_CACHE_MAGIC ||
                   header->entry_count > SHARED_DNS_CACHE_ENTRIES) {
            // Old-format or foreign mapping: do not trust it.
            ok = false;
        }
    }
    ReleaseMutex(hMutex);

    if (!ok) {
        if (pBase) UnmapViewOfFile(pBase);
        if (hMapping) CloseHandle(hMapping);
        CloseHandle(hMutex); // C-12(a): no leaked mutex handle on failure
        return false;
    }
    g_hSharedCacheMutex   = hMutex;
    g_hSharedCacheMapping = hMapping;
    g_pSharedHeader       = header;
    g_pSharedCache        = (SharedDnsCacheEntry*)(pBase + sizeof(SharedDnsCacheHeader));
    return true;
}

// C-12(a): initialise exactly once per process (it used to be retried, and
// leak a mutex handle, on every resolve whenever the mapping failed).
// Global\ needs SeCreateGlobalPrivilege for the first creator; non-elevated
// processes fall back to a per-session Local\ cache.
void InitSharedDnsCache() {
    std::call_once(g_SharedCacheInitOnce, []() {
        if (!TryOpenSharedCache(L"Global\\GhostDnsCacheMutex", L"Global\\GhostDnsCache"))
            TryOpenSharedCache(L"Local\\GhostDnsCacheMutex", L"Local\\GhostDnsCache");
    });
}

// Look up a domain in the shared DNS cache. Returns true and fills `results` on hit.
// Caller must NOT hold g_hSharedCacheMutex.
bool SharedDnsCacheLookup(const char* domain, std::vector<DWORD>& results) {
    if (!g_pSharedCache) return false;
    if (!domain || !DomainFitsSharedEntry(domain)) return false;

    DWORD hash = HashDomainForCache(domain);
    DWORD now  = GetTickCount();

    if (!LockSharedCache()) return false;

    for (DWORD i = 0; i < g_pSharedHeader->entry_count; i++) {
        if (EntryMatches(g_pSharedCache[i], hash, domain) &&
            g_pSharedCache[i].expire_tick > now) {
            for (int j = 0; j < 4; j++) {
                if (g_pSharedCache[i].ips[j] == 0) break;
                results.push_back(g_pSharedCache[i].ips[j]);
            }
            g_pSharedCache[i].access_tick = now;
            ReleaseMutex(g_hSharedCacheMutex);
            NetLog("[DNS-Cache] HIT: %s (%d IPs)", domain, (int)results.size());
            return true;
        }
    }

    ReleaseMutex(g_hSharedCacheMutex);
    NetLog("[DNS-Cache] MISS: %s", domain);
    return false;
}

// Insert resolved IPs into the shared DNS cache.
void SharedDnsCacheInsert(const char* domain, const std::vector<DWORD>& ips) {
    if (!g_pSharedCache || ips.empty()) return;
    if (!domain || !DomainFitsSharedEntry(domain)) return;

    DWORD hash = HashDomainForCache(domain);
    DWORD now  = GetTickCount();
    DWORD expire = now + g_pSharedHeader->max_ttl_ms;

    if (!LockSharedCache()) return;

    // Try to find an existing slot for this domain, or an empty slot
    int emptySlot = -1;
    DWORD lruTick  = 0xFFFFFFFF;
    int lruSlot    = 0;

    for (DWORD i = 0; i < g_pSharedHeader->entry_count; i++) {
        // Update existing entry (same hash AND same name)
        if (EntryMatches(g_pSharedCache[i], hash, domain)) {
            memset(g_pSharedCache[i].ips, 0, sizeof(g_pSharedCache[i].ips));
            for (size_t j = 0; j < ips.size() && j < 4; j++) {
                g_pSharedCache[i].ips[j] = ips[j];
            }
            g_pSharedCache[i].expire_tick = expire;
            g_pSharedCache[i].access_tick = now;
            ReleaseMutex(g_hSharedCacheMutex);
            return;
        }

        // Track empty slot
        if (g_pSharedCache[i].domain_hash == 0 || g_pSharedCache[i].expire_tick <= now) {
            // Treat expired entries as empty
            if (emptySlot < 0) {
                emptySlot = i;
                // Clear it immediately
                g_pSharedCache[i].domain_hash = 0;
                g_pSharedCache[i].domain[0] = '\0';
                memset(g_pSharedCache[i].ips, 0, sizeof(g_pSharedCache[i].ips));
            }
        }

        // Track LRU (for fallback if no empty slot)
        if (g_pSharedCache[i].access_tick < lruTick) {
            lruTick = g_pSharedCache[i].access_tick;
            lruSlot = i;
        }
    }

    int slot = (emptySlot >= 0) ? emptySlot : lruSlot;
    g_pSharedCache[slot].domain_hash = hash;
    memset(g_pSharedCache[slot].ips, 0, sizeof(g_pSharedCache[slot].ips));
    for (size_t j = 0; j < ips.size() && j < 4; j++) {
        g_pSharedCache[slot].ips[j] = ips[j];
    }
    strncpy_s(g_pSharedCache[slot].domain, domain, sizeof(g_pSharedCache[slot].domain) - 1);
    g_pSharedCache[slot].expire_tick = expire;
    g_pSharedCache[slot].access_tick = now;

    ReleaseMutex(g_hSharedCacheMutex);
    NetLog("[DNS-Cache] INSERT: %s (%d IPs)", domain, (int)ips.size());
}
