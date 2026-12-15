#include "parsers/common.h"

static bool is_xray_balancer_config(std::string_view obj) {
    if (obj.contains("\"balancers\"")) return true;
    if (obj.contains("\"balancerTag\"")) return true;
    return false;
}

std::vector<Balancer> parse_balancers(std::string_view decoded, const std::vector<Proxy>& standalone_proxies) {
    if (decoded.contains("proxies:") && decoded.contains("proxy-groups:")) {
        auto cb = parse_clash_balancers(decoded);
        if (!cb.empty()) return cb;
    }

    std::vector<Balancer> balancers;
    size_t first_char = decoded.find_first_not_of(" \t\r\n");
    if (first_char == std::string_view::npos || (decoded[first_char] != '[' && decoded[first_char] != '{')) {
        return balancers;
    }

    for (auto config_obj : json_objects(decoded)) {
        if (!is_xray_balancer_config(config_obj)) continue;
        std::string remarks = json_extract_string(config_obj, "remarks");
        if (remarks.empty()) remarks = json_extract_string(config_obj, "ps");
        if (remarks.empty()) remarks = json_extract_string(config_obj, "tag");
        if (remarks.empty()) remarks = "Auto Balancer";

        Balancer b{};
        safe_strncpy(b.name, remarks.c_str());
        safe_strncpy(b.type, "url-test");
        b.xray_config = config_obj;

        int idx = 1;
        for (auto outbound : json_objects(json_extract_member(config_obj, "outbounds"))) {
            Proxy p = parse_xray_outbound_obj(outbound, "");
            if (!p.protocol[0]) continue;
            auto matched = std::ranges::find_if(standalone_proxies, [&](const Proxy& sp) {
                return iequals(sp.server, p.server) && sp.port == p.port;
            });
            if (matched != standalone_proxies.end()) b.proxies.emplace_back(matched->name);
            else if (p.name[0]) b.proxies.emplace_back(p.name);
            else b.proxies.push_back(std::format("{} #{}", remarks, idx));
            ++idx;
        }
        if (!b.proxies.empty()) balancers.push_back(std::move(b));
    }
    return balancers;
}

void parse_subscription(std::string_view payload, std::vector<Proxy>& out_proxies, std::vector<Balancer>& out_balancers, std::vector<Rule>& out_rules) {
    std::string_view decoded;
    std::string decoded_buf;
    size_t first_char = payload.find_first_not_of(" \t\r\n");
    if (first_char != std::string_view::npos && (payload[first_char] == '[' || payload[first_char] == '{')) {
        decoded = payload;
    } else if (payload.contains("proxies:")) {
        decoded = payload;
    } else {
        if (payload.contains("://")) {
            decoded = payload;
        } else {
            decoded_buf = base64_decode(payload);
            decoded = decoded_buf;
        }
    }

    out_proxies = parse_proxies(decoded);
    out_balancers = parse_balancers(decoded, out_proxies);
    out_rules = parse_xray_rules(decoded);
}

std::vector<Proxy> parse_proxies(std::string_view decoded) {
    if (decoded.contains("proxies:")) {
        auto clash_proxies = parse_clash_yaml(decoded);
        if (!clash_proxies.empty()) return clash_proxies;
    }

    std::vector<Proxy> proxies;
    std::vector<std::string_view> balancer_configs;

    size_t first_char = decoded.find_first_not_of(" \t\r\n");
    if (first_char != std::string_view::npos && (decoded[first_char] == '[' || decoded[first_char] == '{')) {
        for (auto config_obj : json_objects(decoded)) {
            if (is_xray_balancer_config(config_obj)) {
                balancer_configs.push_back(config_obj);
                continue;
            }
            std::string remarks = json_extract_string(config_obj, "remarks");
            if (remarks.empty()) remarks = json_extract_string(config_obj, "ps");

            auto outbounds = json_extract_member(config_obj, "outbounds");
            if (outbounds.starts_with('[')) {
                for (auto outbound : json_objects(outbounds)) {
                    Proxy p = parse_xray_outbound_obj(outbound, remarks);
                    if (p.protocol[0]) proxies.push_back(std::move(p));
                }
            } else {
                Proxy p = parse_xray_outbound_obj(config_obj, remarks);
                if (p.protocol[0]) proxies.push_back(std::move(p));
            }
        }

        // If no standalone proxies were found but we have balancer configs (edge case: only balancers in sub)
        if (proxies.empty() && !balancer_configs.empty()) {
            for (auto b_cfg : balancer_configs) {
                std::string remarks = json_extract_string(b_cfg, "remarks");
                if (remarks.empty()) remarks = json_extract_string(b_cfg, "ps");
                if (remarks.empty()) remarks = "Proxy";

                int idx = 1;
                for (auto outbound : json_objects(json_extract_member(b_cfg, "outbounds"))) {
                    Proxy p = parse_xray_outbound_obj(outbound, "");
                    if (!p.protocol[0]) continue;
                    safe_strncpy(p.name, std::format("{} #{}", remarks, idx++).c_str());
                    proxies.push_back(std::move(p));
                }
            }
        }

        if (!proxies.empty()) return proxies;
    }

    // Proxy contains large fixed fields. Avoid repeatedly relocating the entire
    // list as it grows, but don't reserve for blank lines or unbounded input.
    size_t candidates = 0;
    for (size_t pos = 0; candidates < 16384 && (pos = decoded.find("://", pos)) != decoded.npos; pos += 3)
        ++candidates;
    proxies.reserve(candidates);
    size_t start = 0;
    while (start < decoded.length()) {
        size_t nl = decoded.find('\n', start);
        if (nl == std::string_view::npos) nl = decoded.length();
        std::string_view line = decoded.substr(start, nl - start);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);

        if (!line.empty()) {
            Proxy p = parse_uri(line);
            if (p.protocol[0]) proxies.push_back(std::move(p));
        }
        start = nl + 1;
    }
    return proxies;
}
