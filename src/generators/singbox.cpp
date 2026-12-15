#include "common.h"

std::string gen_singbox(const std::vector<Proxy>& proxies, std::string_view platform, const std::vector<Rule>& rules, const std::vector<Balancer>& balancers, bool force_balancer) {
    std::string route_extra = ",\"auto_detect_interface\":true";
    if (platform == "android") {
        route_extra += ",\"override_android_vpn\":true";
    }

    struct SbRuleSet {
        std::string tag;
        std::string url;
    };
    std::vector<SbRuleSet> rule_sets;
    auto add_rule_set = [&](const std::string& tag, const std::string& url) {
        for (const auto& rs : rule_sets) {
            if (rs.tag == tag) return;
        }
        rule_sets.push_back({tag, url});
    };

    std::string sing_rules = "[{\"action\":\"sniff\"},{\"mode\":\"or\",\"type\":\"logical\",\"rules\":[{\"protocol\":\"dns\"},{\"port\":53}],\"action\":\"hijack-dns\"},{\"outbound\":\"direct\",\"ip_is_private\":true}";

    for (const auto& r : rules) {
        std::string target_out = "Proxy";
        std::string_view r_out = r.outbound;
        bool is_reject = (r_out == "block" || r_out == "reject");
        if (r_out == "direct") target_out = "direct";
        else if (r_out == "proxy" || r_out == "Proxy") target_out = "Proxy";
        else if (!r_out.empty()) target_out = r.outbound;

        if (!r.protocols.empty()) {
            sing_rules += ",{";
            if (is_reject) sing_rules += "\"action\":\"reject\",";
            else sing_rules += std::format("\"outbound\":\"{}\",", target_out);
            sing_rules += "\"protocol\":[";
            for (size_t k = 0; k < r.protocols.size(); k++) {
                if (k > 0) sing_rules += ",";
                sing_rules += std::format("\"{}\"", sanitize_json(r.protocols[k]));
            }
            sing_rules += "]}";
        }

        std::vector<std::string> domain_suffixes;
        std::vector<std::string> full_domains;
        std::vector<std::string> dom_rule_sets;

        for (const auto& dom : r.domains) {
            std::string_view d = dom;
            if (d.starts_with("geosite:")) {
                std::string tag = std::format("geosite-{}", d.substr(8));
                std::string url = std::format("https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/{}.srs", tag);
                add_rule_set(tag, url);
                dom_rule_sets.push_back(tag);
            } else if (d.starts_with("full:")) {
                full_domains.push_back(std::string(d.substr(5)));
            } else if (d.starts_with("domain:")) {
                domain_suffixes.push_back(std::string(d.substr(7)));
            } else if (!d.starts_with("regexp:")) {
                domain_suffixes.push_back(std::string(d));
            }
        }

        if (!domain_suffixes.empty()) {
            sing_rules += ",{";
            if (is_reject) sing_rules += "\"action\":\"reject\",";
            else sing_rules += std::format("\"outbound\":\"{}\",", target_out);
            sing_rules += "\"domain_suffix\":[";
            for (size_t k = 0; k < domain_suffixes.size(); k++) {
                if (k > 0) sing_rules += ",";
                sing_rules += std::format("\"{}\"", sanitize_json(domain_suffixes[k]));
            }
            sing_rules += "]}";
        }

        if (!full_domains.empty()) {
            sing_rules += ",{";
            if (is_reject) sing_rules += "\"action\":\"reject\",";
            else sing_rules += std::format("\"outbound\":\"{}\",", target_out);
            sing_rules += "\"domain\":[";
            for (size_t k = 0; k < full_domains.size(); k++) {
                if (k > 0) sing_rules += ",";
                sing_rules += std::format("\"{}\"", sanitize_json(full_domains[k]));
            }
            sing_rules += "]}";
        }

        if (!dom_rule_sets.empty()) {
            sing_rules += ",{";
            if (is_reject) sing_rules += "\"action\":\"reject\",";
            else sing_rules += std::format("\"outbound\":\"{}\",", target_out);
            sing_rules += "\"rule_set\":[";
            for (size_t k = 0; k < dom_rule_sets.size(); k++) {
                if (k > 0) sing_rules += ",";
                sing_rules += std::format("\"{}\"", sanitize_json(dom_rule_sets[k]));
            }
            sing_rules += "]}";
        }

        bool has_private_ip = false;
        std::vector<std::string> ip_rule_sets;
        std::vector<std::string> cidrs;

        for (const auto& ip : r.ips) {
            std::string_view i = ip;
            if (i == "geoip:private") {
                has_private_ip = true;
            } else if (i.starts_with("geoip:")) {
                std::string tag = std::format("geoip-{}", i.substr(6));
                std::string url = std::format("https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/{}.srs", tag);
                add_rule_set(tag, url);
                ip_rule_sets.push_back(tag);
            } else {
                std::string s(i);
                bool is_v6 = (s.find(':') != std::string::npos);
                if (s.find('/') == std::string::npos) {
                    if (is_v6) s += "/128";
                    else s += "/32";
                }
                cidrs.push_back(s);
            }
        }

        if (has_private_ip) {
            sing_rules += ",{";
            if (is_reject) sing_rules += "\"action\":\"reject\",";
            else sing_rules += std::format("\"outbound\":\"{}\",", target_out);
            sing_rules += "\"ip_is_private\":true}";
        }

        if (!ip_rule_sets.empty()) {
            sing_rules += ",{";
            if (is_reject) sing_rules += "\"action\":\"reject\",";
            else sing_rules += std::format("\"outbound\":\"{}\",", target_out);
            sing_rules += "\"rule_set\":[";
            for (size_t k = 0; k < ip_rule_sets.size(); k++) {
                if (k > 0) sing_rules += ",";
                sing_rules += std::format("\"{}\"", sanitize_json(ip_rule_sets[k]));
            }
            sing_rules += "]}";
        }

        if (!cidrs.empty()) {
            sing_rules += ",{";
            if (is_reject) sing_rules += "\"action\":\"reject\",";
            else sing_rules += std::format("\"outbound\":\"{}\",", target_out);
            sing_rules += "\"ip_cidr\":[";
            for (size_t k = 0; k < cidrs.size(); k++) {
                if (k > 0) sing_rules += ",";
                sing_rules += std::format("\"{}\"", sanitize_json(cidrs[k]));
            }
            sing_rules += "]}";
        }

        if (!r.port.empty()) {
            sing_rules += ",{";
            if (is_reject) sing_rules += "\"action\":\"reject\",";
            else sing_rules += std::format("\"outbound\":\"{}\",", target_out);
            sing_rules += std::format("\"port\":[{}]}}", r.port);
        }
    }
    sing_rules += "]";

    std::string rule_set_json;
    if (!rule_sets.empty()) {
        rule_set_json = ",\"rule_set\":[";
        for (size_t k = 0; k < rule_sets.size(); k++) {
            if (k > 0) rule_set_json += ",";
            rule_set_json += std::format("{{\"type\":\"remote\",\"tag\":\"{}\",\"format\":\"binary\",\"url\":\"{}\"}}",
                                         rule_sets[k].tag, rule_sets[k].url);
        }
        rule_set_json += "]";
    }

    std::string out = std::format("{{\n"
                                  "  \"dns\": {{\"strategy\":\"ipv4_only\",\"rules\":[{{\"server\":\"remote\",\"query_type\":[\"A\",\"AAAA\"]}}],\"servers\":[{{\"tag\":\"cf-dns\",\"type\":\"tls\",\"server\":\"1.1.1.1\"}},{{\"tag\":\"local\",\"type\":\"local\"}},{{\"tag\":\"remote\",\"type\":\"fakeip\",\"inet4_range\":\"198.18.0.0/15\",\"inet6_range\":\"fc00::/18\"}}]}},\n"
                                  "  \"http_clients\": [{{\"tag\":\"default\"}}],\n"
                                  "  \"log\": {{\"level\":\"info\",\"disabled\":false,\"timestamp\":true}},\n"
                                  "  \"route\": {{\"default_domain_resolver\":\"local\",\"default_http_client\":\"default\",\"rules\":{}{}{}}},\n"
                                  "  \"inbounds\": [{{\"mtu\":9000,\"tag\":\"tun-in\",\"type\":\"tun\",\"stack\":\"mixed\",\"auto_route\":true,\"strict_route\":true,\"address\":[\"172.19.0.1/30\",\"fdfe:dcba:9876::1/126\"],\"endpoint_independent_nat\":true}},{{\"tag\":\"mixed-in\",\"type\":\"mixed\",\"users\":[],\"listen\":\"127.0.0.1\",\"listen_port\":2412,\"set_system_proxy\":false}}],\n"
                                  "  \"outbounds\": [\n",
                                  sing_rules, route_extra, rule_set_json);
    std::string outbounds_arr;
    outbounds_arr.reserve(proxies.size() * 368);
    std::vector<std::string> valid_proxy_names;
    valid_proxy_names.reserve(proxies.size());
    bool first = true;
    for (size_t i = 0; i < proxies.size(); i++) {
        const auto& p = proxies[i];
        if (!p.protocol[0]) continue;
        if (std::string_view(p.type) == "xhttp") continue; // Sing-box does not support xhttp

        const auto& s_name = valid_proxy_names.emplace_back(sanitize_json(p.name));

        if (!first) outbounds_arr += ",\n";
        first = false;

        std::string_view sb_type = p.protocol;
        if (sb_type == "https") sb_type = "http";
        else if (sb_type == "ss") sb_type = "shadowsocks";
        else if (sb_type == "socks5") sb_type = "socks";
        else if (sb_type == "hy2") sb_type = "hysteria2";

        outbounds_arr += "    {\n";
        std::format_to(std::back_inserter(outbounds_arr), "      \"type\": \"{}\",\n"
                                     "      \"tag\": \"{}\",\n"
                                     "      \"server\": \"{}\",\n"
                                     "      \"server_port\": {}",
                                     sanitize_json(sb_type), s_name, sanitize_json(p.server), p.port);

        std::string_view proto = p.protocol;
        if (proto == "vless" || proto == "vmess") {
            outbounds_arr += ",\n      \"uuid\": ";
            append_json_string(outbounds_arr, p.uuid);
            if (proto == "vmess") {
                outbounds_arr += std::format(",\n      \"security\": {},\n      \"alter_id\": {}",
                                             json_quote(cipher_or(p, "auto")), vmess_alter_id(p));
            }
            if (proto == "vless" && p.flow[0]) {
                outbounds_arr += std::format(",\n      \"flow\": {}", json_quote(p.flow));
            }
        } else if (proto == "trojan") {
            outbounds_arr += std::format(",\n      \"password\": {}", json_quote(p.uuid));
        } else if (proto == "shadowsocks" || proto == "ss") {
            outbounds_arr += std::format(",\n      \"method\": \"{}\",\n      \"password\": \"{}\"",
                                         sanitize_json(cipher_or(p, "aes-128-gcm")), sanitize_json(p.uuid));
        } else if (proto == "http" || proto == "https") {
            if (p.uuid[0]) {
                outbounds_arr += std::format(",\n      \"password\": {}", json_quote(p.uuid));
            }
        } else if (proto == "socks" || proto == "socks5") {
            outbounds_arr += ",\n      \"version\": \"5\"";
            if (p.uuid[0]) {
                outbounds_arr += std::format(",\n      \"password\": {}", json_quote(p.uuid));
            }
        } else if (is_hysteria(proto)) {
            outbounds_arr += std::format(",\n      \"{}\": {}", is_hysteria2(proto) ? "password" : "auth_str", json_quote(p.uuid));
            if (p.obfs[0]) {
                outbounds_arr += std::format(",\n      \"obfs\": {{\n        \"type\": {}", json_quote(p.obfs));
                if (!p.obfs_pass.empty()) outbounds_arr += std::format(",\n        \"password\": {}", json_quote(p.obfs_pass));
                outbounds_arr += "\n      }";
            }
            if (proto == "hysteria" && p.up[0]) {
                int up_val = atoi(p.up);
                if (up_val > 0) outbounds_arr += std::format(",\n      \"up_mbps\": {}", up_val);
            }
            if (proto == "hysteria" && p.down[0]) {
                int down_val = atoi(p.down);
                if (down_val > 0) outbounds_arr += std::format(",\n      \"down_mbps\": {}", down_val);
            }
        }

        std::string_view sec = p.security;
        const bool use_reality = sec == "reality" && !is_hysteria(proto) && proto != "http" && proto != "https";
        if (sec == "tls" || use_reality || is_hysteria(proto) || proto == "https") {
            outbounds_arr += ",\n      \"tls\": {\n        \"enabled\": true";
            if (p.sni[0]) outbounds_arr += std::format(",\n        \"server_name\": {}", json_quote(p.sni));
            if (!use_reality && p.allow_insecure.has_value()) {
                outbounds_arr += std::format(",\n        \"insecure\": {}", *p.allow_insecure);
            }
            // sing-box's QUIC path requires standard TLS, not uTLS.
            if (p.fp[0] && !is_hysteria(proto)) {
                outbounds_arr += std::format(",\n        \"utls\": {{ \"enabled\": true, \"fingerprint\": \"{}\" }}", sanitize_json(p.fp));
            }
            if (p.alpn[0]) outbounds_arr += std::format(",\n        \"alpn\": {}", json_alpn(p.alpn));
            if (use_reality) {
                outbounds_arr += std::format(",\n        \"reality\": {{\n          \"enabled\": true,\n          \"public_key\": {}", json_quote(p.pbk));
                if (p.sid[0]) outbounds_arr += std::format(",\n          \"short_id\": {}", json_quote(p.sid));
                outbounds_arr += "\n        }";
            }
            outbounds_arr += "\n      }";
        }

        std::string_view ptype = p.type;
        if (!is_hysteria(proto) && p.type[0] && ptype != "tcp") {
            outbounds_arr += ",\n      \"transport\": {\n        \"type\": ";
            append_json_string(outbounds_arr, p.type);
            if (ptype == "ws" || ptype == "httpupgrade" || ptype == "xhttp") {
                const char* host_val = p.host[0] ? p.host : (p.sni[0] ? p.sni : p.server);
                outbounds_arr += ",\n        \"path\": ";
                append_json_string(outbounds_arr, p.path[0] ? p.path : "/");
                outbounds_arr += ",\n        \"headers\": { \"Host\": ";
                append_json_string(outbounds_arr, host_val);
                outbounds_arr += " }";
                if (ptype == "xhttp" && !p.extra.empty()) {
                    outbounds_arr += std::format(",\n        \"extra\": {}", p.extra);
                }
            } else if (ptype == "grpc") {
                outbounds_arr += std::format(",\n        \"service_name\": {}", json_quote(p.path));
            }
            outbounds_arr += "\n      }";
        }

        outbounds_arr += "\n    }";
    }

    bool add_our = balancers.empty() || force_balancer;

    std::string selector_outbounds;
    if (add_our && !valid_proxy_names.empty()) {
        selector_outbounds += "\"Auto\", ";
    }

    std::string balancer_outbounds;
    for (const auto& b : balancers) {
        std::vector<std::string> valid_b_proxies;
        for (const auto& pn : b.proxies) {
            for (const auto& vpn : valid_proxy_names) {
                if (vpn == pn) {
                    valid_b_proxies.push_back(pn);
                    break;
                }
            }
        }
        if (!valid_b_proxies.empty()) {
            selector_outbounds += std::format("\"{}\", ", sanitize_json(b.name));
            balancer_outbounds += "    {\n"
                                  "      \"type\": \"urltest\",\n"
                                  + std::format("      \"tag\": \"{}\",\n", sanitize_json(b.name))
                                  + "      \"outbounds\": [";
            for (size_t k = 0; k < valid_b_proxies.size(); k++) {
                if (k > 0) balancer_outbounds += ", ";
                balancer_outbounds += std::format("\"{}\"", sanitize_json(valid_b_proxies[k]));
            }
            balancer_outbounds += "]\n    },\n";
        }
    }

    std::string members;
    members.reserve(valid_proxy_names.size() * 12);
    for (const auto& vpn : valid_proxy_names) {
        if (!members.empty()) members += ", ";
        members += '"';
        members += vpn;
        members += '"';
    }
    if (!members.empty()) selector_outbounds += members;
    else if (selector_outbounds.ends_with(", ")) {
        selector_outbounds.resize(selector_outbounds.size() - 2);
    }

    out.reserve(out.size() + outbounds_arr.size() + selector_outbounds.size() +
                balancer_outbounds.size() + (add_our ? members.size() : 0) + 384);
    if (!selector_outbounds.empty()) {
        out += std::format("    {{\n      \"type\": \"selector\",\n      \"tag\": \"Proxy\",\n      \"outbounds\": [{}]\n    }},\n",
                           selector_outbounds);
        if (!balancer_outbounds.empty()) {
            out += balancer_outbounds;
        }
        if (add_our && !valid_proxy_names.empty()) {
            out += std::format("    {{\n      \"type\": \"urltest\",\n      \"tag\": \"Auto\",\n      \"outbounds\": [{}]\n    }},\n",
                               members);
        }
    }

    out += "    {\n      \"tag\": \"direct\",\n      \"type\": \"direct\"\n    }";
    if (!outbounds_arr.empty()) {
        out += ",\n";
        out += outbounds_arr;
    }
    out += "\n  ]\n}\n";
    return out;
}
