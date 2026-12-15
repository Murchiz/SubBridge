#pragma once
#include "types.h"
#include <charconv>

inline int parse_port(std::string_view digits) {
    if (digits.empty()) return 0;
    int port = 0;
    const auto end = digits.data() + digits.size();
    const auto [ptr, ec] = std::from_chars(digits.data(), end, port);
    return ec == std::errc{} && ptr == end && port > 0 && port <= 65535 ? port : 0;
}

inline bool parse_endpoint(std::string_view endpoint, Proxy& p) {
    const auto colon = endpoint.rfind(':');
    if (colon == endpoint.npos) return false;
    auto host = endpoint.substr(0, colon);
    if (host.starts_with('[') && host.ends_with(']')) {
        host = host.substr(1, host.size() - 2);
        if (!host.contains(':')) return false;
    } else if (host.contains(':')) return false;
    if (host.empty() || host.size() >= sizeof(p.server) || host.find_first_of("[] \t\r\n") != host.npos) return false;
    host.copy(p.server, host.size());
    p.server[host.size()] = 0;
    p.port = parse_port(endpoint.substr(colon + 1));
    return p.port != 0;
}
