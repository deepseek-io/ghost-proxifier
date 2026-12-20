// g++ -std=c++17 tests/dashboard-cache.cpp -o /tmp/ghost-dashboard-test
#include "../gui/dashboard_cache.h"
#include <cassert>
#include <iostream>

int main() {
    DashboardCache cache;
    int probes = 0;
    for (unsigned tick = 0; tick <= 60; ++tick) {
        for (unsigned pid = 1; pid <= 444; ++pid) {
            const bool heartbeat = pid == 8 && tick >= 2;
            if (!cache.interested(pid, pid <= 7, heartbeat, false)) continue;
            bool injected = cache.check(pid, 100 + pid, tick * 1000, heartbeat, false, [&] {
                ++probes;
                return pid == 1 || heartbeat || pid == 9;
            });
            assert(injected == (pid == 1 || heartbeat || pid == 9));
        }
        cache.finish();
        if (tick == 0) assert(probes == 444);
        if (tick == 1) assert(probes == 444);
        if (tick == 2) assert(probes == 445);
    }
    assert(probes == 444 + 8 * 4 + 4);
    std::cout << "444 processes: " << probes - 444 << " module checks over 60 ticks after startup\n";
    assert(!cache.interested(10, false, false, false));
    assert(cache.interested(10, false, false, true));
    assert(cache.interested(9, false, false, false));
    assert(!cache.check(9, 999, 61000, false, false, [] { return false; })); // PID reused
    assert(cache.check(9, 999, 61001, false, true, [] { return true; })); // explicit refresh
    assert(!cache.check(9, 999, 61002, false, true, [] { return false; })); // detached
    assert(!cache.check(8, 108, 61002, false, false, [] { return false; })); // heartbeat lost
    assert(cache.check(11, 0, 61003, false, false, [] { return true; }));
    assert(!cache.check(11, 0, 61004, false, false, [] { return false; })); // unknown creation
    cache.finish();
    assert(!cache.interested(1, false, false, false)); // exited
    assert(!cache.interested(8, false, false, false));
    assert(!cache.interested(9, false, false, false));
}
