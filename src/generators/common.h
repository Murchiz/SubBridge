#pragma once
#include "generator.h"
#include "utils.h"
#include <algorithm>
#include <charconv>
#include <cstring>
#include <cstdlib>
#include <format>
#include <iterator>
#include <string_view>
#include <stdexcept>
#include <unordered_map>

inline bool is_hysteria2(std::string_view protocol) {
    return protocol == "hysteria2" || protocol == "hy2";
}

inline bool is_hysteria(std::string_view protocol) {
    return protocol == "hysteria" || is_hysteria2(protocol);
}

inline void append_json_string(std::string& out, std::string_view value) {
    out += '"';
    append_json_escaped(out, value);
    out += '"';
}

inline std::string json_quote(std::string_view value) {
    std::string out;
    out.reserve(value.size() + 2);
    append_json_string(out, value);
    return out;
}

inline std::string_view cipher_or(const Proxy& p, std::string_view fallback) {
    return p.cipher.empty() ? fallback : std::string_view(p.cipher);
}

inline int vmess_alter_id(const Proxy& p) {
    std::string_view digits = p.alterId;
    int id = 0;
    const auto end = digits.data() + digits.size();
    const auto [ptr, ec] = std::from_chars(digits.data(), end, id);
    return ec == std::errc{} && ptr == end && id >= 0 ? id : 0;
}

inline std::string json_alpn(std::string_view alpn) {
    std::string out = "[";
    while (!alpn.empty()) {
        const auto comma = alpn.find(',');
        if (out.size() > 1) out += ", ";
        append_json_string(out, alpn.substr(0, comma));
        if (comma == std::string_view::npos) break;
        alpn.remove_prefix(comma + 1);
    }
    return out + "]";
}

std::string format_xray_proxy_outbound(const Proxy& p, std::string_view tag, std::string_view indent,
                                             bool flat_vless = false);

std::string gen_v2rayn(const std::vector<Proxy>& proxies);

std::string gen_throne_json(const std::vector<Proxy>& proxies);

std::string gen_throne(const std::vector<Proxy>& proxies);

std::string gen_v2rayn_outbound(const std::vector<Proxy>& proxies, const std::vector<Balancer>& balancers,
                               bool force_balancer);
