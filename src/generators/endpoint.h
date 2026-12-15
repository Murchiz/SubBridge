#pragma once
#include "types.h"

inline std::string uri_endpoint(const Proxy& p) {
    std::string_view host = p.server;
    if (host.contains(':') && !host.starts_with('[')) return std::format("[{}]:{}", host, p.port);
    return std::format("{}:{}", host, p.port);
}
