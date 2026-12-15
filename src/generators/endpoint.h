#pragma once
#include "types.h"

inline void append_uri_endpoint(std::string& out, const Proxy& p) {
    std::string_view host = p.server;
    const bool bracket = host.contains(':') && !host.starts_with('[');
    if (bracket) out += '[';
    out += host;
    if (bracket) out += ']';
    out += ':';
    out += std::to_string(p.port);
}
