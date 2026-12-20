#pragma once

#include <cstdint>
#include <map>

// Owned by the GUI's serialized dashboard scan. Heartbeats are discovery
// hints only: the first observation still requires an actual module check.
class DashboardCache {
    using Pid = std::uint32_t;
    struct Entry {
        std::uint64_t created, checked;
        bool injected, heartbeat, seen;
    };
    std::map<Pid, Entry> entries;
    bool initial = true;

public:
    bool interested(Pid pid, bool managed, bool heartbeat, bool changed) const {
        if (initial || managed || heartbeat || changed) return true;
        const auto it = entries.find(pid);
        return it != entries.end() && it->second.injected;
    }

    template<class Probe>
    bool check(Pid pid, std::uint64_t created, std::uint64_t now,
               bool heartbeat, bool changed, Probe probe) {
        auto it = entries.find(pid);
        if (created && it != entries.end() && it->second.created == created &&
            !changed && it->second.heartbeat == heartbeat &&
            now - it->second.checked < 15000) {
            it->second.seen = true;
            return it->second.injected;
        }
        const bool injected = probe();
        entries[pid] = {created, now, injected, heartbeat, true};
        return injected;
    }

    // Commit only complete snapshots. Drop exited and no-longer-relevant PIDs.
    void finish() {
        initial = false;
        for (auto it = entries.begin(); it != entries.end();) {
            if (!it->second.seen) it = entries.erase(it);
            else {
                it->second.seen = false;
                ++it;
            }
        }
    }
};
