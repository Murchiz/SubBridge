#include "conversion.h"
#include "server.h"
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <thread>
#ifdef _WIN32
#include <psapi.h>
#else
#include <sys/resource.h>
#endif

static size_t peak_kib() {
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS counters{};
    if (!GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof(counters))) return 0;
    return counters.PeakWorkingSetSize / 1024;
#else
    rusage usage{};
    getrusage(RUSAGE_SELF, &usage);
    return usage.ru_maxrss; // Linux
#endif
}

// Use the production listener, queue, fetch and conversion code without
// loading the user's configuration or exposing a public port.
static int serve(const char* source, int port, int ttl, const char* target) {
    if (port <= 0 || port > 65535) return 1;
    auto& route = g_Routes[g_RouteCount++];
    route.local_port = port;
    route.url_count = 1;
    if (target) {
        // User-Agent auto-detection maps Xray to share links, not Xray JSON.
        route.is_convert = 1;
        copy_limited(route.target, sizeof(route.target), target);
    }
    copy_limited(route.urls[0], sizeof(route.urls[0]), source);
    if (ttl > 0) route.cache = make_upstream_cache(ttl);
#ifdef _WIN32
    g_Stop = CreateEvent(nullptr, TRUE, FALSE, nullptr);
    if (!g_Stop) return 1;
#endif
    std::jthread shutdown([] {
        std::getchar();
#ifdef _WIN32
        SetEvent(g_Stop);
#else
        g_Stop = 1;
#endif
    });
    server_loop(true);
    shutdown.join();
#ifdef _WIN32
    CloseHandle(g_Stop);
#endif
    return 0;
}

int main(int argc, char** argv) {
    if ((argc == 5 || argc == 6) && std::string_view(argv[1]) == "serve")
        return serve(argv[2], std::atoi(argv[3]), std::atoi(argv[4]), argc == 6 ? argv[5] : nullptr);
    if (argc != 3) return 1;
    Route route;
    copy_limited(route.urls[0], sizeof(route.urls[0]), argv[1]);
    route.url_count = 1;
    auto input = fetch_upstream(route, 0);
    if (!input) return 1;
    using Clock = std::chrono::steady_clock;
    using Ms = std::chrono::duration<double, std::milli>;
    Conversion conversion;
    auto start = Clock::now();
    conversion.add(input->body);
    auto parsed = Clock::now();
    auto result = conversion.generate(argv[2]);
    auto done = Clock::now();
    std::println("{} {} {} {} {}", conversion.node_count(), result.size(),
                 Ms(parsed-start).count(), Ms(done-parsed).count(), peak_kib());
    return result.empty();
}
