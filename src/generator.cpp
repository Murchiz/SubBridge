#include "generator.h"
#include "utils.h"
#include <algorithm>
#include <charconv>
#include <cstring>
#include <cstdlib>
#include <format>
#include <string_view>
#include <stdexcept>
#include <unordered_map>

namespace {

bool is_hysteria2(std::string_view protocol) {
    return protocol == "hysteria2" || protocol == "hy2";
}

bool is_hysteria(std::string_view protocol) {
    return protocol == "hysteria" || is_hysteria2(protocol);
}

std::string json_alpn(std::string_view alpn) {
    std::string out = "[";
    while (!alpn.empty()) {
        const auto comma = alpn.find(',');
        if (out.size() > 1) out += ", ";
        out += std::format("\"{}\"", sanitize_json(alpn.substr(0, comma)));
        if (comma == std::string_view::npos) break;
        alpn.remove_prefix(comma + 1);
    }
    return out + "]";
}

} // namespace

std::string gen_clash(const std::vector<Proxy>& proxies, const std::vector<Rule>& rules, const std::vector<Balancer>& balancers, bool force_balancer) {
    std::string out = "mixed-port: 7890\n"
                      "socks-port: 7891\n"
                      "allow-lan: true\n"
                      "mode: rule\n"
                      "log-level: info\n"
                      "proxies:\n";
    std::string proxy_names;
    for (const auto& p : proxies) {
        if (!p.protocol[0]) continue;
        
        std::string s_name = sanitize_json(p.name);
        proxy_names += std::format("      - {}\n", s_name);
        
        out += std::format("  - name: {}\n"
                           "    type: {}\n"
                           "    server: {}\n"
                           "    port: {}\n",
                           s_name, is_hysteria2(p.protocol) ? "hysteria2" : p.protocol, std::string_view(p.server), p.port);

        std::string_view proto = p.protocol;
        if (proto == "vless" || proto == "vmess") {
            out += std::format("    uuid: {}\n", std::string_view(p.uuid));
            if (proto == "vmess") {
                out += "    alterId: 0\n"
                       "    cipher: auto\n";
            }
            if (proto == "vless") {
                out += "    udp: true\n"
                       "    packet-encoding: xudp\n";
                if (p.flow[0]) {
                    out += std::format("    flow: {}\n", std::string_view(p.flow));
                }
                if (p.cipher[0] && strcmp(p.cipher, "none") != 0) {
                    out += std::format("    encryption: \"{}\"\n", sanitize_json(p.cipher));
                }
            }
        } else if (proto == "trojan") {
            out += std::format("    password: {}\n"
                               "    udp: true\n", std::string_view(p.uuid));
        } else if (is_hysteria(proto)) {
            out += std::format("    {}: {}\n", is_hysteria2(proto) ? "password" : "auth_str", std::string_view(p.uuid));
            if (p.obfs[0]) out += std::format("    obfs: {}\n", std::string_view(p.obfs));
            if (p.obfs_pass[0]) {
                out += std::format("    {}: {}\n", is_hysteria2(proto) ? "obfs-password" : "obfs-parameter", std::string_view(p.obfs_pass));
            }
            out += std::format("    up: {}\n"
                               "    down: {}\n",
                               std::string_view(p.up[0] ? p.up : "100 Mbps"),
                               std::string_view(p.down[0] ? p.down : "100 Mbps"));
        }

        std::string net = p.type;
        if (net == "httpupgrade") net = "ws";
        if (!is_hysteria(proto) && p.type[0]) {
            out += std::format("    network: {}\n", net);
        }

        std::string_view sec = p.security;
        if (sec == "tls" || sec == "reality" || is_hysteria(proto)) {
            if (!is_hysteria(proto)) out += "    tls: true\n";
            if (p.sni[0]) out += std::format("    {}: {}\n", is_hysteria(proto) ? "sni" : "servername", std::string_view(p.sni));
            if (is_hysteria(proto) || (sec == "tls" && p.allow_insecure.has_value())) {
                out += std::format("    skip-cert-verify: {}\n", p.allow_insecure.value_or(false));
            }
            if (p.fp[0]) out += std::format("    client-fingerprint: {}\n", std::string_view(p.fp));
            if (p.alpn[0]) {
                out += "    alpn:\n";
                std::string_view alpn_str = p.alpn;
                size_t s = 0;
                while (s < alpn_str.length()) {
                    size_t c = alpn_str.find(',', s);
                    if (c == std::string_view::npos) c = alpn_str.length();
                    out += std::format("      - {}\n", alpn_str.substr(s, c - s));
                    s = c + 1;
                }
            }
        }

        if (sec == "reality") {
            out += std::format("    reality-opts:\n"
                               "      public-key: {}\n", std::string_view(p.pbk));
            if (p.sid[0]) out += std::format("      short-id: {}\n", std::string_view(p.sid));
        }

        std::string_view ptype = p.type;
        if (ptype == "ws") {
            const char* host_val = p.host[0] ? p.host : (p.sni[0] ? p.sni : p.server);
            out += std::format("    ws-opts:\n"
                               "      path: \"{}\"\n"
                               "      headers:\n"
                               "        Host: {}\n",
                               std::string_view(p.path[0] ? p.path : "/"), host_val);
        } else if (ptype == "grpc") {
            out += std::format("    grpc-opts:\n"
                               "      grpc-service-name: {}\n", std::string_view(p.path));
        } else if (ptype == "xhttp") {
            const char* host_val = p.host[0] ? p.host : (p.sni[0] ? p.sni : p.server);
            out += std::format("    xhttp-opts:\n"
                               "      path: {}\n"
                               "      host: {}\n",
                               std::string_view(p.path[0] ? p.path : "/"), host_val);
            if (p.mode[0]) out += std::format("      mode: {}\n", std::string_view(p.mode));
            if (p.extra[0]) out += std::format("      extra: {}\n", std::string_view(p.extra));
        } else if (ptype == "httpupgrade") {
            const char* host_val = p.host[0] ? p.host : (p.sni[0] ? p.sni : p.server);
            out += std::format("    ws-opts:\n"
                               "      path: {}\n"
                               "      headers:\n"
                               "        Host: {}\n"
                               "      v2ray-http-upgrade: true\n"
                               "      v2ray-http-upgrade-fast-open: true\n",
                               std::string_view(p.path[0] ? p.path : "/"), host_val);
        }
    }
    
    bool add_our = balancers.empty() || force_balancer;

    std::string groups = "proxy-groups:\n"
                         "  - name: Proxy\n"
                         "    type: select\n"
                         "    proxies:\n";
    if (add_our) {
        groups += "      - Auto\n";
    }
    for (const auto& b : balancers) {
        if (!b.proxies.empty()) {
            groups += std::format("      - {}\n", sanitize_json(b.name));
        }
    }
    groups += proxy_names;

    for (const auto& b : balancers) {
        if (b.proxies.empty()) continue;
        std::string b_type = b.type[0] ? b.type : "url-test";
        if (b_type == "urltest") b_type = "url-test";
        groups += std::format("  - name: {}\n"
                              "    type: {}\n", sanitize_json(b.name), b_type);
        if (b_type == "url-test") {
            groups += "    url: http://www.gstatic.com/generate_204\n"
                      "    interval: 300\n";
        }
        groups += "    proxies:\n";
        for (const auto& p_name : b.proxies) {
            groups += std::format("      - {}\n", sanitize_json(p_name));
        }
    }

    if (add_our) {
        groups += "  - name: Auto\n"
                  "    type: url-test\n"
                  "    url: http://www.gstatic.com/generate_204\n"
                  "    interval: 300\n"
                  "    proxies:\n" + proxy_names;
    }
    groups += "rules:\n";
    out += groups;

    std::string clash_rules;
    for (const auto& r : rules) {
        std::string target = "Proxy";
        std::string_view r_out = r.outbound;
        if (r_out == "direct") target = "DIRECT";
        else if (r_out == "block" || r_out == "reject") target = "REJECT";
        else if (r_out == "proxy" || r_out == "Proxy") target = "Proxy";
        else if (!r_out.empty()) target = r.outbound;

        for (const auto& dom : r.domains) {
            std::string_view d = dom;
            if (d.starts_with("domain:")) d = d.substr(7);
            if (d.starts_with("full:")) {
                clash_rules += std::format("  - DOMAIN,{},{}\n", d.substr(5), target);
            } else if (d.starts_with("geosite:")) {
                clash_rules += std::format("  - GEOSITE,{},{}\n", d.substr(8), target);
            } else if (!d.starts_with("regexp:")) {
                clash_rules += std::format("  - DOMAIN-SUFFIX,{},{}\n", d, target);
            }
        }
        for (const auto& ip : r.ips) {
            std::string_view i = ip;
            if (i == "geoip:private") {
                clash_rules += std::format("  - GEOIP,private,{},no-resolve\n", target);
            } else if (i.starts_with("geoip:")) {
                clash_rules += std::format("  - GEOIP,{},{},no-resolve\n", i.substr(6), target);
            } else {
                bool is_v6 = i.contains(':');
                if (!i.contains('/')) {
                    if (is_v6) clash_rules += std::format("  - IP-CIDR6,{}/128,{},no-resolve\n", i, target);
                    else clash_rules += std::format("  - IP-CIDR,{}/32,{},no-resolve\n", i, target);
                } else {
                    if (is_v6) clash_rules += std::format("  - IP-CIDR6,{},{},no-resolve\n", i, target);
                    else clash_rules += std::format("  - IP-CIDR,{},{},no-resolve\n", i, target);
                }
            }
        }
        if (!r.port.empty()) {
            clash_rules += std::format("  - DST-PORT,{},{}\n", r.port, target);
        }
    }
    clash_rules += "  - MATCH,Proxy\n";
    out += clash_rules;
    return out;
}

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
    std::string proxy_tags;
    std::string outbounds_arr;
    std::vector<std::string> valid_proxy_names;
    bool first = true;
    for (size_t i = 0; i < proxies.size(); i++) {
        const auto& p = proxies[i];
        if (!p.protocol[0]) continue;
        if (std::string_view(p.type) == "xhttp") continue; // Sing-box does not support xhttp
        
        std::string s_name = sanitize_json(p.name);
        valid_proxy_names.push_back(s_name);
        proxy_tags += std::format("\"{}\",", s_name);
        
        if (!first) outbounds_arr += ",\n";
        first = false;
        
        std::string sb_type = p.protocol;
        if (sb_type == "https") sb_type = "http";
        else if (sb_type == "ss") sb_type = "shadowsocks";
        else if (sb_type == "socks5") sb_type = "socks";
        else if (sb_type == "hy2") sb_type = "hysteria2";

        outbounds_arr += "    {\n";
        outbounds_arr += std::format("      \"type\": \"{}\",\n"
                                     "      \"tag\": \"{}\",\n"
                                     "      \"server\": \"{}\",\n"
                                     "      \"server_port\": {}",
                                     sb_type, s_name, std::string_view(p.server), p.port);

        std::string_view proto = p.protocol;
        if (proto == "vless" || proto == "vmess") {
            outbounds_arr += std::format(",\n      \"uuid\": \"{}\"", std::string_view(p.uuid));
            if (proto == "vmess") {
                outbounds_arr += ",\n      \"security\": \"auto\"";
            }
            if (proto == "vless" && p.flow[0]) {
                outbounds_arr += std::format(",\n      \"flow\": \"{}\"", std::string_view(p.flow));
            }
        } else if (proto == "trojan") {
            outbounds_arr += std::format(",\n      \"password\": \"{}\"", std::string_view(p.uuid));
        } else if (proto == "shadowsocks" || proto == "ss") {
            outbounds_arr += std::format(",\n      \"method\": \"{}\",\n      \"password\": \"{}\"",
                                         std::string_view(p.cipher[0] ? p.cipher : "aes-128-gcm"), std::string_view(p.uuid));
        } else if (proto == "http" || proto == "https") {
            if (p.uuid[0]) {
                outbounds_arr += std::format(",\n      \"password\": \"{}\"", std::string_view(p.uuid));
            }
        } else if (proto == "socks" || proto == "socks5") {
            outbounds_arr += ",\n      \"version\": \"5\"";
            if (p.uuid[0]) {
                outbounds_arr += std::format(",\n      \"password\": \"{}\"", std::string_view(p.uuid));
            }
        } else if (is_hysteria(proto)) {
            outbounds_arr += std::format(",\n      \"{}\": \"{}\"", is_hysteria2(proto) ? "password" : "auth_str", std::string_view(p.uuid));
            if (p.obfs[0]) {
                outbounds_arr += std::format(",\n      \"obfs\": {{\n        \"type\": \"{}\"", std::string_view(p.obfs));
                if (p.obfs_pass[0]) outbounds_arr += std::format(",\n        \"password\": \"{}\"", std::string_view(p.obfs_pass));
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
            if (p.sni[0]) outbounds_arr += std::format(",\n        \"server_name\": \"{}\"", std::string_view(p.sni));
            if (!use_reality && p.allow_insecure.has_value()) {
                outbounds_arr += std::format(",\n        \"insecure\": {}", *p.allow_insecure);
            }
            // sing-box's QUIC path requires standard TLS, not uTLS.
            if (p.fp[0] && !is_hysteria(proto)) {
                outbounds_arr += std::format(",\n        \"utls\": {{ \"enabled\": true, \"fingerprint\": \"{}\" }}", sanitize_json(p.fp));
            }
            if (p.alpn[0]) outbounds_arr += std::format(",\n        \"alpn\": {}", json_alpn(p.alpn));
            if (use_reality) {
                outbounds_arr += std::format(",\n        \"reality\": {{\n          \"enabled\": true,\n          \"public_key\": \"{}\"", std::string_view(p.pbk));
                if (p.sid[0]) outbounds_arr += std::format(",\n          \"short_id\": \"{}\"", std::string_view(p.sid));
                outbounds_arr += "\n        }";
            }
            outbounds_arr += "\n      }";
        }

        std::string_view ptype = p.type;
        if (!is_hysteria(proto) && p.type[0] && ptype != "tcp") {
            outbounds_arr += std::format(",\n      \"transport\": {{\n        \"type\": \"{}\"", std::string_view(p.type));
            if (ptype == "ws" || ptype == "httpupgrade" || ptype == "xhttp") {
                const char* host_val = p.host[0] ? p.host : (p.sni[0] ? p.sni : p.server);
                outbounds_arr += std::format(",\n        \"path\": \"{}\",\n        \"headers\": {{ \"Host\": \"{}\" }}",
                                             std::string_view(p.path[0] ? p.path : "/"), host_val);
                if (ptype == "xhttp" && p.extra[0]) {
                    outbounds_arr += std::format(",\n        \"extra\": {}", std::string_view(p.extra));
                }
            } else if (ptype == "grpc") {
                outbounds_arr += std::format(",\n        \"service_name\": \"{}\"", std::string_view(p.path));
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

    for (const auto& vpn : valid_proxy_names) {
        selector_outbounds += std::format("\"{}\", ", vpn);
    }
    if (!selector_outbounds.empty() && selector_outbounds.ends_with(", ")) {
        selector_outbounds.resize(selector_outbounds.size() - 2);
    }

    if (!selector_outbounds.empty()) {
        out += std::format("    {{\n      \"type\": \"selector\",\n      \"tag\": \"Proxy\",\n      \"outbounds\": [{}]\n    }},\n",
                           selector_outbounds);
        if (!balancer_outbounds.empty()) {
            out += balancer_outbounds;
        }
        if (add_our && !valid_proxy_names.empty()) {
            std::string auto_members;
            for (size_t k = 0; k < valid_proxy_names.size(); k++) {
                if (k > 0) auto_members += ", ";
                auto_members += std::format("\"{}\"", valid_proxy_names[k]);
            }
            out += std::format("    {{\n      \"type\": \"urltest\",\n      \"tag\": \"Auto\",\n      \"outbounds\": [{}]\n    }},\n",
                               auto_members);
        }
    }

    out += "    {\n      \"tag\": \"direct\",\n      \"type\": \"direct\"\n    }";
    if (!outbounds_arr.empty()) {
        out += ",\n" + outbounds_arr;
    }
    out += "\n  ]\n}\n";
    return out;
}

static std::string format_xray_proxy_outbound(const Proxy& p, std::string_view tag, std::string_view indent,
                                             bool flat_vless = false) {
    std::string proto = p.protocol;
    const bool hy2 = is_hysteria2(proto);
    if (proto == "hysteria") {
        throw std::invalid_argument("Hysteria 1 is not supported by Xray JSON targets; use a Hysteria-capable target.");
    }
    if (hy2) proto = "hysteria";
    else if (proto == "ss") proto = "shadowsocks";
    else if (proto == "https") proto = "http";
    else if (proto == "socks5") proto = "socks";

    std::string out = std::format("{}{{\n"
                                  "{}  \"tag\": \"{}\",\n"
                                  "{}  \"protocol\": \"{}\",\n", indent, indent, tag, indent, proto);

    if (hy2) {
        out += std::format("{}  \"settings\": {{\n"
                           "{}    \"address\": \"{}\",\n"
                           "{}    \"port\": {},\n"
                           "{}    \"version\": 2\n"
                           "{}  }}", indent, indent, sanitize_json(p.server), indent, p.port, indent, indent);
    } else if (proto == "vless" && flat_vless) {
        // Throne's typed Xray VLESS profile stores the endpoint and user together.
        out += std::format("{0}  \"settings\": {{\"address\": \"{1}\", \"port\": {2}, "
                           "\"id\": \"{3}\", \"encryption\": \"{4}\"",
                           indent, sanitize_json(p.server), p.port, sanitize_json(p.uuid),
                           sanitize_json(p.cipher[0] ? p.cipher : "none"));
        if (p.flow[0]) out += std::format(", \"flow\": \"{}\"", sanitize_json(p.flow));
        out += "}";
    } else if (proto == "vless" || proto == "vmess") {
        out += std::format("{}  \"settings\": {{\n"
                           "{}    \"vnext\": [\n"
                           "{}      {{\n"
                           "{}        \"address\": \"{}\",\n"
                           "{}        \"port\": {},\n"
                           "{}        \"users\": [\n"
                           "{}          {{\n"
                           "{}            \"id\": \"{}\"",
                           indent, indent, indent, indent, sanitize_json(p.server), indent, p.port, indent, indent, indent, sanitize_json(p.uuid));
        if (proto == "vless") {
            std::string enc = p.cipher[0] ? sanitize_json(p.cipher) : "none";
            out += std::format(",\n{}            \"encryption\": \"{}\"", indent, enc);
            if (p.flow[0]) out += std::format(",\n{}            \"flow\": \"{}\"", indent, sanitize_json(p.flow));
        } else if (proto == "vmess") {
            int alt = (p.alterId[0]) ? atoi(p.alterId) : 0;
            out += std::format(",\n{}            \"alterId\": {},\n{}            \"security\": \"{}\"",
                               indent, alt, indent, sanitize_json(p.cipher[0] ? p.cipher : "auto"));
        }
        out += std::format("\n{}          }}\n"
                           "{}        ]\n"
                           "{}      }}\n"
                           "{}    ]\n"
                           "{}  }}", indent, indent, indent, indent, indent);
    } else if (proto == "trojan") {
        out += std::format("{}  \"settings\": {{\n"
                           "{}    \"servers\": [\n"
                           "{}      {{\n"
                           "{}        \"address\": \"{}\",\n"
                           "{}        \"port\": {},\n"
                           "{}        \"password\": \"{}\"\n"
                           "{}      }}\n"
                           "{}    ]\n"
                           "{}  }}", indent, indent, indent, indent, sanitize_json(p.server), indent, p.port, indent, sanitize_json(p.uuid), indent, indent, indent);
    } else if (proto == "shadowsocks") {
        out += std::format("{}  \"settings\": {{\n"
                           "{}    \"servers\": [\n"
                           "{}      {{\n"
                           "{}        \"address\": \"{}\",\n"
                           "{}        \"port\": {},\n"
                           "{}        \"method\": \"{}\",\n"
                           "{}        \"password\": \"{}\"\n"
                           "{}      }}\n"
                           "{}    ]\n"
                           "{}  }}", indent, indent, indent, indent, sanitize_json(p.server), indent, p.port, indent, sanitize_json(p.cipher[0] ? p.cipher : "aes-128-gcm"), indent, sanitize_json(p.uuid), indent, indent, indent);
    } else if (proto == "socks" || proto == "http") {
        out += std::format("{0}  \"settings\": {{\n"
                           "{0}    \"servers\": [\n"
                           "{0}      {{\n"
                           "{0}        \"address\": \"{1}\",\n"
                           "{0}        \"port\": {2},\n"
                           "{0}        \"users\": []\n"
                           "{0}      }}\n"
                           "{0}    ]\n"
                           "{0}  }}", indent, sanitize_json(p.server), p.port);
    }

    if (hy2 && !p.xray_stream_settings.empty()) {
        out += std::format(",\n{}  \"streamSettings\": {}\n{}}}",
                           indent, p.xray_stream_settings, indent);
        return out;
    }
    if (flat_vless) {
        // Throne's typed Xray VLESS profile uses a flat endpoint, but reads
        // the Xray transport and security settings in their original shape.
        const auto mux = json_extract_object(p.xray_outbound, "mux");
        if (!mux.empty()) out += std::format(",\n  \"mux\": {}", mux);
        const auto stream = json_extract_object(p.xray_outbound, "streamSettings");
        if (!stream.empty()) return out + std::format(",\n  \"streamSettings\": {}\n}}", stream);
    }

    std::string net = hy2 ? "hysteria" : (p.type[0] ? p.type : "tcp");
    if (flat_vless && net == "tcp") net = "raw";

    out += std::format(",\n{}  \"streamSettings\": {{\n"
                       "{}    \"network\": \"{}\"", indent, indent, sanitize_json(net));

    if (!p.finalmask.empty()) {
        out += std::format(",\n{}    \"finalmask\": {}", indent, p.finalmask);
    }

    if (hy2) {
        out += std::format(",\n{}    \"hysteriaSettings\": {{\n"
                           "{}      \"version\": 2,\n"
                           "{}      \"auth\": \"{}\"\n"
                           "{}    }}", indent, indent, indent, sanitize_json(p.uuid), indent);
        if (p.obfs[0] && p.finalmask.empty()) {
            if (std::string_view(p.obfs) != "salamander") {
                throw std::invalid_argument("Unsupported Hysteria 2 obfuscation for Xray JSON targets.");
            }
            out += std::format(",\n{}    \"finalmask\": {{\"udp\": [{{\"type\": \"salamander\", "
                               "\"settings\": {{\"password\": \"{}\"}}}}]}}", indent, sanitize_json(p.obfs_pass));
        }
    } else if (net == "tcp") {
        out += std::format(",\n{}    \"tcpSettings\": {{}}", indent);
    } else if (net == "ws" || net == "httpupgrade") {
        out += std::format(",\n{}    \"{}Settings\": {{\n"
                           "{}      \"path\": \"{}\"", indent, net, indent, sanitize_json(p.path[0] ? p.path : "/"));
        if (p.host[0] || p.sni[0]) {
            const auto host = sanitize_json(p.host[0] ? p.host : p.sni);
            if (net == "ws") out += std::format(",\n{}      \"headers\": {{ \"Host\": \"{}\" }}", indent, host);
            else out += std::format(",\n{}      \"host\": \"{}\"", indent, host);
        }
        out += std::format("\n{}    }}", indent);
    } else if (net == "grpc") {
        out += std::format(",\n{}    \"grpcSettings\": {{\n"
                           "{}      \"serviceName\": \"{}\",\n"
                           "{}      \"multiMode\": {}", indent, indent, sanitize_json(p.path),
                           indent, std::string_view(p.mode) == "multi");
        if (p.host[0]) out += std::format(",\n{}      \"authority\": \"{}\"", indent, sanitize_json(p.host));
        out += std::format("\n{}    }}", indent);
    } else if (net == "xhttp") {
        out += std::format(",\n{}    \"xhttpSettings\": {{\n"
                           "{}      \"path\": \"{}\"", indent, indent, sanitize_json(p.path[0] ? p.path : "/"));
        if (p.host[0] || p.sni[0]) {
            out += std::format(",\n{}      \"host\": \"{}\"", indent, sanitize_json(p.host[0] ? p.host : p.sni));
        }
        if (p.mode[0]) {
            out += std::format(",\n{}      \"mode\": \"{}\"", indent, sanitize_json(p.mode));
        }
        if (p.extra[0]) {
            out += std::format(",\n{}      \"extra\": {}", indent, std::string_view(p.extra));
        }
        out += std::format("\n{}    }}", indent);
    }

    std::string sec = hy2 ? "tls" : (p.security[0] ? p.security : "none");
    if (std::string_view(p.protocol) == "https" && sec == "none") sec = "tls";

    out += std::format(",\n{}    \"security\": \"{}\"", indent, sanitize_json(sec));
    if (sec == "reality") {
        out += std::format(",\n{}    \"realitySettings\": {{\n"
                           "{}      \"serverName\": \"{}\",\n"
                           "{}      \"{}\": \"{}\"",
                           indent, indent, sanitize_json(p.sni[0] ? p.sni : p.server),
                           indent, flat_vless ? "password" : "publicKey", sanitize_json(p.pbk));
        if (p.sid[0]) out += std::format(",\n{}      \"shortId\": \"{}\"", indent, sanitize_json(p.sid));
        if (p.fp[0]) out += std::format(",\n{}      \"fingerprint\": \"{}\"", indent, sanitize_json(p.fp));
        out += std::format("\n{}    }}", indent);
    } else if (sec == "tls") {
        out += std::format(",\n{}    \"tlsSettings\": {{\n"
                           "{}      \"serverName\": \"{}\"", indent, indent, sanitize_json(p.sni[0] ? p.sni : p.server));
        if (p.fp[0]) out += std::format(",\n{}      \"fingerprint\": \"{}\"", indent, sanitize_json(p.fp));
        if (p.allow_insecure.has_value()) {
            out += std::format(",\n{}      \"allowInsecure\": {}", indent, *p.allow_insecure);
        }
        if (p.alpn[0] || hy2) {
            out += std::format(",\n{}      \"alpn\": {}", indent, json_alpn(p.alpn[0] ? p.alpn : "h3"));
        }
        out += std::format("\n{}    }}", indent);
    }

    out += std::format("\n{}  }}\n{}}}", indent, indent);
    return out;
}

std::string gen_xray(const std::vector<Proxy>& proxies, std::string_view remarks, const std::vector<Rule>& rules) {
    std::string out = "{\n"
                      "  \"dns\": {\n"
                      "    \"servers\": [\n"
                      "      \"https://8.8.8.8/dns-query\",\n"
                      "      \"https://1.1.1.1/dns-query\"\n"
                      "    ],\n"
                      "    \"queryStrategy\": \"UseIPv4\"\n"
                      "  },\n"
                      "  \"routing\": {\n"
                      "    \"rules\": [\n";

    bool first_rule = true;
    for (const auto& r : rules) {
        if (!first_rule) out += ",\n";
        first_rule = false;
        out += "      {\n"
               "        \"type\": \"field\",\n";
        
        std::string_view r_out = r.outbound;
        std::string tag;
        if (r_out == "block" || r_out == "reject") tag = "block";
        else if (r_out == "direct") tag = "direct";
        else tag = "proxy";
        out += std::format("        \"outboundTag\": \"{}\"", tag);

        if (!r.protocols.empty()) {
            out += ",\n        \"protocol\": [";
            for (size_t k = 0; k < r.protocols.size(); k++) {
                if (k > 0) out += ", ";
                out += std::format("\"{}\"", sanitize_json(r.protocols[k]));
            }
            out += "]";
        }
        if (!r.domains.empty()) {
            out += ",\n        \"domain\": [\n";
            for (size_t k = 0; k < r.domains.size(); k++) {
                if (k > 0) out += ",\n";
                std::string_view d = r.domains[k];
                if (d.starts_with("domain:")) d = d.substr(7);
                if (d.starts_with("full:")) d = d.substr(5);
                out += std::format("          \"{}\"", sanitize_json(d));
            }
            out += "\n        ]";
        }
        if (!r.ips.empty()) {
            out += ",\n        \"ip\": [\n";
            for (size_t k = 0; k < r.ips.size(); k++) {
                if (k > 0) out += ",\n";
                out += std::format("          \"{}\"", sanitize_json(r.ips[k]));
            }
            out += "\n        ]";
        }
        if (!r.port.empty()) {
            out += std::format(",\n        \"port\": \"{}\"", sanitize_json(r.port));
        }
        out += "\n      }";
    }

    out += "\n    ],\n"
           "    \"domainMatcher\": \"hybrid\",\n"
           "    \"domainStrategy\": \"IPIfNonMatch\"\n"
           "  },\n"
           "  \"inbounds\": [\n"
           "    {\n"
           "      \"tag\": \"socks\",\n"
           "      \"port\": 10808,\n"
           "      \"listen\": \"127.0.0.1\",\n"
           "      \"protocol\": \"socks\",\n"
           "      \"settings\": {\n"
           "        \"udp\": true,\n"
           "        \"auth\": \"noauth\"\n"
           "      },\n"
           "      \"sniffing\": {\n"
           "        \"enabled\": true,\n"
           "        \"routeOnly\": false,\n"
           "        \"destOverride\": [\"http\", \"tls\", \"quic\"]\n"
           "      }\n"
           "    },\n"
           "    {\n"
           "      \"tag\": \"http\",\n"
           "      \"port\": 10809,\n"
           "      \"listen\": \"127.0.0.1\",\n"
           "      \"protocol\": \"http\",\n"
           "      \"settings\": {\n"
           "        \"allowTransparent\": false\n"
           "      },\n"
           "      \"sniffing\": {\n"
           "        \"enabled\": true,\n"
           "        \"routeOnly\": false,\n"
           "        \"destOverride\": [\"http\", \"tls\", \"quic\"]\n"
           "      }\n"
           "    }\n"
           "  ],\n"
           "  \"outbounds\": [\n";

    bool first_out = true;
    for (size_t i = 0; i < proxies.size(); i++) {
        const auto& p = proxies[i];
        if (!p.protocol[0]) continue;

        if (!first_out) out += ",\n";
        first_out = false;

        std::string tag = (i == 0 && proxies.size() == 1) ? "proxy" : (p.name[0] ? sanitize_json(p.name) : std::format("proxy_{}", i + 1));
        out += format_xray_proxy_outbound(p, tag, "    ");
    }

    if (!first_out) out += ",\n";
    out += "    {\n      \"tag\": \"direct\",\n      \"protocol\": \"freedom\"\n    },\n"
           "    {\n      \"tag\": \"block\",\n      \"protocol\": \"blackhole\"\n    }\n"
           "  ]";

    if (!remarks.empty()) {
        out += std::format(",\n  \"remarks\": \"{}\"", sanitize_json(remarks));
    }

    out += "\n}\n";
    return out;
}

static std::string gen_share_links(const std::vector<Proxy>& proxies) {
    std::string out;
    for (const auto& p : proxies) {
        if (!p.protocol[0]) continue;
        std::string_view proto = p.protocol;
        if (proto == "vless" || proto == "trojan") {
            std::string uri = std::format("{}://{}@{}:{}?", std::string_view(p.protocol), std::string_view(p.uuid), std::string_view(p.server), p.port);
            if (proto == "vless") {
                std::string enc = (p.cipher[0] && strcmp(p.cipher, "none") != 0) ? url_encode(p.cipher) : "none";
                uri += std::format("encryption={}&", enc);
            }
            
            std::string net = p.type[0] ? p.type : "tcp";
            if (net == "httpupgrade") net = "ws";
            uri += std::format("type={}&", net);

            if (p.security[0]) uri += std::format("security={}&", std::string_view(p.security));
            if (p.flow[0]) uri += std::format("flow={}&", std::string_view(p.flow));
            if (p.sni[0]) uri += std::format("sni={}&", std::string_view(p.sni));
            if (p.fp[0]) uri += std::format("fp={}&", std::string_view(p.fp));
            if (p.pbk[0]) uri += std::format("pbk={}&", std::string_view(p.pbk));
            if (p.sid[0]) uri += std::format("sid={}&", std::string_view(p.sid));
            if (p.host[0]) uri += std::format("host={}&", url_encode(p.host));

            if (net == "grpc") {
                uri += std::format("serviceName={}&", url_encode(p.path));
                uri += std::format("mode={}&", std::string_view(p.mode[0] ? p.mode : "gun"));
            } else {
                if (p.path[0]) uri += std::format("path={}&", url_encode(p.path));
                // XHTTP extra settings depend on the selected mode (for example,
                // uplinkDataPlacement=header requires packet-up). Do not drop it.
                if (net == "xhttp" && p.mode[0]) {
                    uri += std::format("mode={}&", url_encode(p.mode));
                }
            }

            if (p.alpn[0]) uri += std::format("alpn={}&", url_encode(p.alpn));
            if (p.extra[0]) uri += std::format("extra={}&", url_encode(p.extra));
            if (!p.finalmask.empty()) uri += std::format("fm={}&", url_encode(p.finalmask));
            if (std::string_view(p.security) == "tls" && p.allow_insecure.has_value()) {
                uri += std::format("allowInsecure={}&", *p.allow_insecure ? 1 : 0);
            }
            
            if (uri.back() == '&' || uri.back() == '?') uri.pop_back();
            
            uri += std::format("#{}\n", url_encode(p.name));
            out += uri;
        }
        else if (proto == "shadowsocks" || proto == "ss") {
            std::string userinfo = std::format("{}:{}", std::string_view(p.cipher[0] ? p.cipher : "aes-128-gcm"), std::string_view(p.uuid));
            std::string uri = std::format("ss://{}@{}:{}#{}\n",
                                          base64_encode(userinfo), std::string_view(p.server), p.port, url_encode(p.name));
            out += uri;
        }
        else if (proto == "vmess") {
            std::string json = std::format("{{\"v\":\"2\",\"ps\":\"{}\",\"add\":\"{}\",\"port\":\"{}\",\"id\":\"{}\",\"aid\":\"0\",\"scy\":\"auto\",\"net\":\"{}\",\"type\":\"none\",\"host\":\"{}\",\"path\":\"{}\",\"tls\":\"{}\",\"sni\":\"{}\",\"alpn\":\"{}\"",
                                           std::string_view(p.name), std::string_view(p.server), p.port, std::string_view(p.uuid), std::string_view(p.type[0] ? p.type : "tcp"),
                                           std::string_view(p.host), std::string_view(p.path), std::string_view(p.security), std::string_view(p.sni), sanitize_json(p.alpn));
            if (p.fp[0]) json += std::format(",\"fp\":\"{}\"", sanitize_json(p.fp));
            if (std::string_view(p.security) == "tls" && p.allow_insecure.has_value()) {
                json += std::format(",\"insecure\":\"{}\"", *p.allow_insecure ? 1 : 0);
            }
            json += "}";
            out += std::format("vmess://{}\n", base64_encode(json));
        }
        else if (is_hysteria(proto)) {
            const bool hy2 = is_hysteria2(proto);
            std::string uri = std::format("{}://{}@{}:{}?", hy2 ? "hysteria2" : "hysteria", std::string_view(p.uuid), std::string_view(p.server), p.port);
            if (p.sni[0]) uri += std::format("{}={}&", hy2 ? "sni" : "peer", url_encode(p.sni));
            if (p.obfs[0]) uri += std::format("obfs={}&", url_encode(p.obfs));
            if (p.obfs_pass[0]) uri += std::format("{}={}&", hy2 ? "obfs-password" : "obfsParam", url_encode(p.obfs_pass));
            if (!hy2 && p.up[0]) uri += std::format("upmbps={}&", std::string_view(p.up));
            if (!hy2 && p.down[0]) uri += std::format("downmbps={}&", std::string_view(p.down));
            if (p.alpn[0]) uri += std::format("alpn={}&", url_encode(p.alpn));
            if (p.fp[0]) uri += std::format("fp={}&", url_encode(p.fp));
            if (p.allow_insecure.has_value()) uri += std::format("insecure={}&", *p.allow_insecure ? 1 : 0);
            if (hy2 && !p.finalmask.empty()) uri += std::format("fm={}&", url_encode(p.finalmask));
            if (uri.back() == '&' || uri.back() == '?') uri.pop_back();
            uri += std::format("#{}\n", url_encode(p.name));
            out += uri;
        }
    }
    return out;
}

std::string gen_v2ray(const std::vector<Proxy>& proxies) {
    return base64_encode(gen_share_links(proxies));
}

static std::string gen_xray_balancer(const std::vector<Proxy>& proxies,
                                     const Balancer& b,
                                     const std::vector<Rule>& rules) {
    // Preserve source-local strategy/settings, selectors, routing and probes.
    // Only synthesize a config for groups originating in other formats.
    if (!b.xray_config.empty()) return b.xray_config;

    std::string out;
    std::string b_tag = b.name[0] ? sanitize_json(b.name) : "Super_Balancer";

    out += "  {\n"
           "    \"dns\": {\n"
           "      \"servers\": [\n"
           "        \"1.1.1.1\",\n"
           "        \"1.0.0.1\"\n"
           "      ],\n"
           "      \"queryStrategy\": \"UseIP\"\n"
           "    },\n"
           "    \"routing\": {\n"
           "      \"rules\": [\n";

    bool first_r = true;
    for (const auto& r : rules) {
        if (!first_r) out += ",\n";
        first_r = false;
        out += "        {\n"
               "          \"type\": \"field\",\n";
        std::string_view r_out = r.outbound;
        std::string tag;
        if (r_out == "block" || r_out == "reject") tag = "block";
        else if (r_out == "direct") tag = "direct";
        else tag = "proxy";
        out += std::format("          \"outboundTag\": \"{}\"", tag);

        if (!r.protocols.empty()) {
            out += ",\n          \"protocol\": [";
            for (size_t k = 0; k < r.protocols.size(); k++) {
                if (k > 0) out += ", ";
                out += std::format("\"{}\"", sanitize_json(r.protocols[k]));
            }
            out += "]";
        }
        if (!r.domains.empty()) {
            out += ",\n          \"domain\": [\n";
            for (size_t k = 0; k < r.domains.size(); k++) {
                if (k > 0) out += ",\n";
                std::string_view d = r.domains[k];
                if (d.starts_with("domain:")) d = d.substr(7);
                if (d.starts_with("full:")) d = d.substr(5);
                out += std::format("            \"{}\"", sanitize_json(d));
            }
            out += "\n          ]";
        }
        if (!r.ips.empty()) {
            out += ",\n          \"ip\": [\n";
            for (size_t k = 0; k < r.ips.size(); k++) {
                if (k > 0) out += ",\n";
                out += std::format("            \"{}\"", sanitize_json(r.ips[k]));
            }
            out += "\n          ]";
        }
        if (!r.port.empty()) {
            out += std::format(",\n          \"port\": \"{}\"", sanitize_json(r.port));
        }
        out += "\n        }";
    }

    if (!first_r) out += ",\n";
    out += std::format("        {{\n"
                       "          \"type\": \"field\",\n"
                       "          \"network\": \"tcp,udp\",\n"
                       "          \"balancerTag\": \"{}\"\n"
                       "        }}\n"
                       "      ],\n"
                       "      \"balancers\": [\n"
                       "        {{\n"
                       "          \"tag\": \"{}\",\n"
                       "          \"selector\": [\n"
                       "            \"proxy\"\n"
                       "          ],\n"
                       "          \"strategy\": {{\n"
                       "            \"type\": \"leastPing\"\n"
                       "          }},\n"
                       "          \"fallbackTag\": \"direct\"\n"
                       "        }}\n"
                       "      ],\n", b_tag, b_tag);

    out += "      \"domainMatcher\": \"hybrid\",\n"
           "      \"domainStrategy\": \"IPIfNonMatch\"\n"
           "    },\n"
           "    \"inbounds\": [\n"
           "      {\n"
           "        \"tag\": \"socks\",\n"
           "        \"port\": 10808,\n"
           "        \"listen\": \"127.0.0.1\",\n"
           "        \"protocol\": \"socks\",\n"
           "        \"settings\": {\n"
           "          \"udp\": true,\n"
           "          \"auth\": \"noauth\"\n"
           "        },\n"
           "        \"sniffing\": {\n"
           "          \"enabled\": true,\n"
           "          \"routeOnly\": false,\n"
           "          \"destOverride\": [\"http\", \"tls\", \"quic\"]\n"
           "        }\n"
           "      },\n"
           "      {\n"
           "        \"tag\": \"http\",\n"
           "        \"port\": 10809,\n"
           "        \"listen\": \"127.0.0.1\",\n"
           "        \"protocol\": \"http\",\n"
           "        \"settings\": {\n"
           "          \"allowTransparent\": false\n"
           "        },\n"
           "        \"sniffing\": {\n"
           "          \"enabled\": true,\n"
           "          \"routeOnly\": false,\n"
           "          \"destOverride\": [\"http\", \"tls\", \"quic\"]\n"
           "        }\n"
           "      }\n"
           "    ],\n"
           "    \"outbounds\": [\n";

    std::vector<const Proxy*> member_proxies;
    for (const auto& pname : b.proxies) {
        for (const auto& p : proxies) {
            if (pname == p.name) {
                member_proxies.push_back(&p);
                break;
            }
        }
    }
    if (member_proxies.empty()) {
        for (const auto& p : proxies) {
            member_proxies.push_back(&p);
        }
    }

    for (size_t m = 0; m < member_proxies.size(); m++) {
        std::string tag = (m == 0) ? "proxy" : std::format("proxy-{}", m + 1);
        out += format_xray_proxy_outbound(*member_proxies[m], tag, "      ");
        out += ",\n";
    }

    out += "      {\n"
           "        \"tag\": \"direct\",\n"
           "        \"protocol\": \"freedom\"\n"
           "      },\n"
           "      {\n"
           "        \"tag\": \"block\",\n"
           "        \"protocol\": \"blackhole\"\n"
           "      }\n"
           "    ],\n"
           "    \"burstObservatory\": {\n"
           "      \"pingConfig\": {\n"
           "        \"timeout\": \"3s\",\n"
           "        \"interval\": \"1m\",\n"
           "        \"sampling\": 1,\n"
           "        \"destination\": \"https://cp.cloudflare.com/generate_204\",\n"
           "        \"connectivity\": \"\"\n"
           "      },\n"
           "      \"subjectSelector\": [\n"
           "        \"proxy\"\n"
           "      ]\n"
           "    },\n";

    out += std::format("    \"remarks\": \"{}\"\n"
                       "  }}", sanitize_json(b.name));
    return out;
}

std::string gen_xray_jsons(const std::vector<Proxy>& proxies,
                           const std::vector<Balancer>& balancers,
                           const std::vector<Rule>& rules) {
    std::string out = "[\n";
    bool first_config = true;

    for (const auto& b : balancers) {
        if (!first_config) out += ",\n";
        first_config = false;

        out += gen_xray_balancer(proxies, b, rules);
    }

    for (const auto& p : proxies) {
        if (!p.protocol[0]) continue;
        if (!first_config) out += ",\n";
        first_config = false;

        std::string single_cfg = gen_xray({p}, p.name, rules);
        std::string indented;
        indented.reserve(single_cfg.size() + 100);
        size_t start = 0;
        while (start < single_cfg.size()) {
            size_t end = single_cfg.find('\n', start);
            if (end == std::string::npos) end = single_cfg.size();
            std::string_view line = std::string_view(single_cfg).substr(start, end - start);
            if (!line.empty() || end < single_cfg.size()) {
                indented += "  ";
                indented += line;
                if (end < single_cfg.size()) indented += '\n';
            }
            start = end + 1;
        }
        while (!indented.empty() && (indented.back() == '\n' || indented.back() == '\r')) {
            indented.pop_back();
        }
        out += indented;
    }

    out += "\n]\n";
    return out;
}

namespace {

// Both clients put unpadded Base64URL JSON in one URL path segment.
void append_internal_link(std::string& out, std::string_view prefix, std::string_view json) {
    auto encoded = base64_encode(json);
    std::ranges::replace(encoded, '+', '-');
    std::ranges::replace(encoded, '/', '_');
    encoded.resize(encoded.find_last_not_of('=') + 1);
    out += prefix;
    out += encoded;
    out += '\n';
}

std::string json_quote(std::string_view value) {
    return std::format("\"{}\"", sanitize_json(value));
}

void add_json_string(std::string& object, std::string_view key, std::string_view value) {
    if (value.empty()) return;
    if (object.back() != '{') object += ',';
    object += std::format("\"{}\":{}", key, json_quote(value));
}

struct V2raynType {
    std::string_view name;
    int number;
};

V2raynType v2rayn_type(std::string_view proto) {
    if (proto == "vmess") return {"vmess", 1};
    if (proto == "ss" || proto == "shadowsocks") return {"shadowsocks", 3};
    if (proto == "socks" || proto == "socks5") return {"socks", 4};
    if (proto == "vless") return {"vless", 5};
    if (proto == "trojan") return {"trojan", 6};
    if (is_hysteria2(proto)) return {"hysteria2", 7};
    if (proto == "http" || proto == "https") return {"http", 10};
    return {};
}

bool valid_endpoint(const Proxy& p) {
    return p.server[0] && p.port > 0 && p.port <= 65535;
}

bool is_custom_xray_server(std::string_view outbound) {
    const auto proto = json_member_string(outbound, "protocol");
    return !proto.empty() && proto != "freedom" && proto != "blackhole" &&
           proto != "dns" && proto != "loopback";
}

void append_v2rayn_outbound(std::string& out, std::string_view id, std::string_view name, std::string_view outbound) {
    append_internal_link(out, "v2rayn://outbound/",
        std::format("{{\"ConfigVersion\":4,\"ConfigType\":13,\"CoreType\":2,"
                    "\"IndexId\":{},\"Remarks\":{},\"CustomOutboundObj\":{}}}",
                    json_quote(id), json_quote(name), outbound));
}

struct HysteriaObfs {
    std::string type, password;
    int min_packet_size = 0, max_packet_size = 0;
};

HysteriaObfs hysteria2_obfs(const Proxy& p) {
    if (p.obfs[0]) return {p.obfs, p.obfs_pass};
    for (auto mask : json_array_items(json_extract_member(p.finalmask, "udp"))) {
        if (json_member_string(mask, "type") != "salamander") continue;
        const auto settings = json_extract_object(mask, "settings");
        const auto packet_size = json_member_string(settings, "packetSize");
        HysteriaObfs obfs{packet_size.empty() ? "salamander" : "gecko", json_member_string(settings, "password")};
        if (const auto dash = packet_size.find('-'); dash != std::string::npos) {
            int min = 0, max = 0;
            const auto middle = packet_size.data() + dash, end = packet_size.data() + packet_size.size();
            const auto first = std::from_chars(packet_size.data(), middle, min);
            const auto second = std::from_chars(middle + 1, end, max);
            if (first.ec == std::errc{} && first.ptr == middle &&
                second.ec == std::errc{} && second.ptr == end && 0 < min && min <= max && max <= 2048) {
                obfs.min_packet_size = min;
                obfs.max_packet_size = max;
            }
        }
        return obfs;
    }
    return {};
}

std::string gen_v2rayn(const std::vector<Proxy>& proxies) {
    std::string out;
    for (size_t i = 0; i < proxies.size(); ++i) {
        const auto& p = proxies[i];
        const auto type = v2rayn_type(p.protocol);
        const auto name = p.name[0] ? p.name : p.server;
        const auto id = std::format("node-{}", i + 1);
        if (!type.number && !is_hysteria(p.protocol) && is_custom_xray_server(p.xray_outbound)) {
            append_v2rayn_outbound(out, id, name, p.xray_outbound);
            continue;
        }
        if (!type.number || !valid_endpoint(p)) continue;

        const bool hy2 = is_hysteria2(p.protocol);
        std::string_view net = p.type;
        if (net.empty() || net == "tcp") net = "raw";
        std::string_view security = p.security;
        if (hy2 || std::string_view(p.protocol) == "https") security = "tls";
        std::string profile = std::format("{{\"ConfigVersion\":4,\"ConfigType\":{},\"IndexId\":{},"
                                          "\"Remarks\":{},\"Address\":{},\"Port\":{}",
                                          type.number, json_quote(id), json_quote(name), json_quote(p.server), p.port);
        add_json_string(profile, "Password", p.uuid);
        if (!hy2) add_json_string(profile, "Network", net);
        add_json_string(profile, "StreamSecurity", security);
        add_json_string(profile, "Sni", p.sni);
        add_json_string(profile, "Alpn", p.alpn);
        add_json_string(profile, "Fingerprint", p.fp);
        add_json_string(profile, "PublicKey", p.pbk);
        add_json_string(profile, "ShortId", p.sid);
        add_json_string(profile, "Finalmask", p.finalmask);
        if (hy2 && !p.xray_stream_settings.empty()) {
            // A typed Hysteria 2 entry can still use Xray and its finalmask.
            profile += ",\"CoreType\":2";
            const auto tls = json_extract_object(p.xray_stream_settings, "tlsSettings");
            add_json_string(profile, "CertSha", json_member_string(tls, "pinnedPeerCertSha256"));
            add_json_string(profile, "VerifyPeerCertByName", json_member_string(tls, "verifyPeerCertByName"));
        }
        if (security == "tls" && p.allow_insecure.has_value()) {
            add_json_string(profile, "AllowInsecure", *p.allow_insecure ? "true" : "false");
        }

        std::string protocol = "{", transport = "{";
        if (type.name == "vless") {
            add_json_string(protocol, "Flow", p.flow);
            add_json_string(protocol, "VlessEncryption", p.cipher[0] ? p.cipher : "none");
        } else if (type.name == "vmess") {
            add_json_string(protocol, "AlterId", p.alterId[0] ? p.alterId : "0");
            add_json_string(protocol, "VmessSecurity", p.cipher[0] ? p.cipher : "auto");
        } else if (type.name == "shadowsocks") {
            add_json_string(protocol, "SsMethod", p.cipher[0] ? p.cipher : "aes-128-gcm");
        } else if (hy2) {
            const auto obfs = hysteria2_obfs(p);
            if (obfs.type == "salamander" || obfs.type == "gecko") {
                add_json_string(protocol, "SalamanderPass", obfs.password);
            }
            if (obfs.min_packet_size > 0) {
                add_json_string(protocol, "GeckoMinPacketSize", std::to_string(obfs.min_packet_size));
                add_json_string(protocol, "GeckoMaxPacketSize", std::to_string(obfs.max_packet_size));
            }
        }
        if (net == "grpc") {
            add_json_string(transport, "GrpcAuthority", p.host);
            add_json_string(transport, "GrpcServiceName", p.path);
            add_json_string(transport, "GrpcMode", p.mode);
        } else {
            add_json_string(transport, "Host", p.host);
            add_json_string(transport, "Path", p.path);
            if (net == "xhttp") {
                add_json_string(transport, "XhttpMode", p.mode);
                add_json_string(transport, "XhttpExtra", p.extra);
            } else if (net == "raw") add_json_string(transport, "RawHeaderType", "none");
        }
        if (protocol.size() > 1) profile += ",\"ProtoExtraObj\":" + protocol + "}";
        if (transport.size() > 1) profile += ",\"TransportExtraObj\":" + transport + "}";
        profile += "}";
        append_internal_link(out, std::format("v2rayn://{}/", type.name), profile);
    }
    return out;
}

void append_throne_tls(std::string& out, const Proxy& p, bool quic = false) {
    const bool reality = !quic && std::string_view(p.security) == "reality";
    out += ",\"tls\":{\"enabled\":true";
    add_json_string(out, "server_name", p.sni);
    if (p.alpn[0]) out += ",\"alpn\":" + json_alpn(p.alpn);
    if (!reality && p.allow_insecure.has_value()) out += std::format(",\"insecure\":{}", *p.allow_insecure);
    if (!quic && p.fp[0]) {
        out += std::format(",\"utls\":{{\"enabled\":true,\"fingerprint\":{}}}", json_quote(p.fp));
    }
    if (reality) {
        out += ",\"reality\":{\"enabled\":true";
        add_json_string(out, "public_key", p.pbk);
        add_json_string(out, "short_id", p.sid);
        out += '}';
    }
    out += '}';
}

std::string throne_hysteria(const Proxy& p, std::string_view name) {
    const bool hy2 = is_hysteria2(p.protocol);
    std::string out = std::format("{{\"type\":\"{}\",\"tag\":{},\"server\":{},\"server_port\":{}",
                                  hy2 ? "hysteria2" : "hysteria", json_quote(name), json_quote(p.server), p.port);
    add_json_string(out, hy2 ? "password" : "auth_str", p.uuid);
    if (hy2) {
        const auto obfs = hysteria2_obfs(p);
        if (!obfs.type.empty()) {
            out += std::format(",\"obfs\":{{\"type\":{},\"password\":{}", json_quote(obfs.type), json_quote(obfs.password));
            if (obfs.min_packet_size > 0) {
                out += std::format(",\"min_packet_size\":{},\"max_packet_size\":{}",
                                   obfs.min_packet_size, obfs.max_packet_size);
            }
            out += '}';
        }
    } else {
        add_json_string(out, "obfs", p.obfs_pass);
        if (const int up = std::atoi(p.up); up > 0) out += std::format(",\"up_mbps\":{}", up);
        if (const int down = std::atoi(p.down); down > 0) out += std::format(",\"down_mbps\":{}", down);
    }
    append_throne_tls(out, p, true);
    return out + '}';
}

std::string gen_throne_json(const std::vector<Proxy>& proxies) {
    std::string out;
    for (const auto& p : proxies) {
        const std::string_view proto = p.protocol;
        const auto name = p.name[0] ? p.name : p.server;
        const auto custom = [&](std::string_view outbound) {
            return std::format("{{\"type\":\"custom\",\"subtype\":\"xrayoutbound\",\"name\":{},\"config\":{}}}",
                               json_quote(name), json_quote(outbound));
        };
        std::string profile;
        if (is_custom_xray_server(p.xray_outbound)) {
            // Throne accepts arbitrary Xray protocols as custom profiles,
            // not as top-level "protocol" objects (only its typed VLESS).
            profile = custom(p.xray_outbound);
        } else if (!valid_endpoint(p)) {
            continue;
        } else if (proto == "vless") {
            profile = format_xray_proxy_outbound(p, sanitize_json(name), "", true);
        } else if (is_hysteria(proto) && p.finalmask.empty()) {
            profile = throne_hysteria(p, name);
        } else if (v2rayn_type(proto).number) {
            profile = custom(format_xray_proxy_outbound(p, sanitize_json(name), ""));
        } else {
            continue;
        }
        append_internal_link(out, "throne://add/", profile);
    }
    return out;
}

std::string throne_server(const Proxy& p, std::string_view name) {
    const std::string_view proto = p.protocol;
    if (is_hysteria(proto)) return throne_hysteria(p, name);

    const auto type = v2rayn_type(proto).name; // Same conventional protocol names.
    if (type.empty()) return {};
    const std::string_view net = p.type;
    const bool plain_tcp = net.empty() || net == "tcp" || net == "raw";
    const bool singbox_transport = plain_tcp || net == "ws" || net == "http" ||
                                   net == "httpupgrade" || net == "quic" ||
                                   (net == "grpc" && std::string_view(p.mode) != "multi" && !p.host[0]);
    // Throne represents Xray-specific VLESS as a normal typed VLESS profile,
    // not as a custom Xray outbound. This keeps transports like XHTTP editable.
    if (proto == "vless" && (!p.xray_outbound.empty() || !p.finalmask.empty() ||
        (p.cipher[0] && std::string_view(p.cipher) != "none") || !singbox_transport ||
        std::string_view(p.flow) == "xtls-rprx-vision-udp443")) {
        return format_xray_proxy_outbound(p, sanitize_json(name), "", true);
    }

    const bool v2ray_transport = type == "vless" || type == "vmess" || type == "trojan";
    // Don't present a server with a different transport or silently drop a
    // finalmask from protocols for which Throne has no typed Xray equivalent.
    if (!p.finalmask.empty() || (v2ray_transport && !singbox_transport)) return {};

    std::string out = std::format("{{\"type\":{},\"tag\":{},\"server\":{},\"server_port\":{}",
                                  json_quote(type), json_quote(name), json_quote(p.server), p.port);
    if (type == "vless" || type == "vmess") {
        add_json_string(out, "uuid", p.uuid);
        add_json_string(out, "packet_encoding", "xudp");
        if (type == "vless") {
            if (std::string_view(p.flow) != "none") add_json_string(out, "flow", p.flow);
        } else {
            add_json_string(out, "security", p.cipher);
            if (const int alter_id = std::atoi(p.alterId); alter_id > 0) {
                out += std::format(",\"alter_id\":{}", alter_id);
            }
        }
    } else {
        add_json_string(out, "password", p.uuid);
        if (type == "shadowsocks") add_json_string(out, "method", p.cipher[0] ? p.cipher : "aes-128-gcm");
    }
    const std::string_view sec = p.security;
    if ((v2ray_transport || type == "http") && (sec == "tls" || sec == "reality" || proto == "https")) {
        append_throne_tls(out, p, net == "quic");
    }
    if (v2ray_transport && !plain_tcp) {
        out += std::format(",\"transport\":{{\"type\":{}", json_quote(net));
        if (net == "grpc") {
            add_json_string(out, "service_name", p.path);
        } else if (net != "quic") {
            add_json_string(out, "path", p.path);
            if (net == "ws" && p.host[0]) out += std::format(",\"headers\":{{\"Host\":{}}}", json_quote(p.host));
            else if (net != "ws") add_json_string(out, "host", p.host);
        }
        out += '}';
    }
    return out + '}';
}

std::string gen_throne(const std::vector<Proxy>& proxies) {
    std::string out;
    for (const auto& p : proxies) {
        if (!valid_endpoint(p)) continue;
        const auto profile = throne_server(p, p.name[0] ? p.name : p.server);
        if (!profile.empty()) append_internal_link(out, "throne://add/", profile);
    }
    return out;
}

enum class V2raynLoad { least_ping = 0, fallback = 1, random = 2, round_robin = 3, least_load = 4 };

V2raynLoad v2rayn_load(std::string_view strategy) {
    if (strategy == "leastLoad") return V2raynLoad::least_load;
    if (strategy == "leastPing" || strategy == "url-test") return V2raynLoad::least_ping;
    if (strategy == "fallback") return V2raynLoad::fallback;
    if (strategy == "roundRobin" || strategy == "load-balance") return V2raynLoad::round_robin;
    return V2raynLoad::random; // Xray's default when strategy is omitted.
}

// Compare the complete outbound, ignoring JSON formatting, member order and
// the top-level tag reassigned by v2rayN. Endpoint-only matching would merge
// distinct credentials, transports or TLS settings on the same host and port.
std::string outbound_identity(std::string_view value, unsigned depth = 0) {
    if (depth > 64 || value.empty()) return {}; // No deduplication for uncomparable inputs.
    if (value.starts_with('"')) return json_quote(decode_json_string(value.substr(1, value.size() - 2)));
    if (value.starts_with('[')) {
        std::string key = "[";
        for (const auto item : json_array_items(value)) {
            auto part = outbound_identity(item, depth + 1);
            if (part.empty()) return {};
            if (key.size() > 1) key += ',';
            key += part;
        }
        return key + ']';
    }
    if (!value.starts_with('{')) return std::string(value);

    std::vector<std::pair<std::string, std::string>> fields;
    value.remove_prefix(1);
    while (true) {
        const auto start = value.find_first_not_of(" \t\r\n");
        if (start == std::string_view::npos) return {};
        value.remove_prefix(start);
        if (value.front() == '}') break;
        const auto name = json_value_prefix(value);
        if (!name.starts_with('"')) return {};
        const auto colon = value.find_first_not_of(" \t\r\n", name.size());
        if (colon == std::string_view::npos || value[colon] != ':') return {};
        const auto member = json_value_prefix(value.substr(colon + 1));
        if (member.empty()) return {};
        auto field = decode_json_string(name.substr(1, name.size() - 2));
        if (depth != 0 || field != "tag") {
            auto part = outbound_identity(member, depth + 1);
            if (part.empty()) return {};
            fields.emplace_back(std::move(field), std::move(part));
        }
        value.remove_prefix(member.data() - value.data() + member.size());
        const auto end = value.find_first_not_of(" \t\r\n");
        if (end == std::string_view::npos) return {};
        if (value[end] == '}') break;
        if (value[end] != ',') return {};
        value.remove_prefix(end + 1);
    }
    std::ranges::sort(fields);
    std::string key = "{";
    for (size_t i = 0; i < fields.size(); ++i) {
        if (i > 0) {
            if (fields[i - 1].first == fields[i].first) return {};
            key += ',';
        }
        key += json_quote(fields[i].first) + ':' + fields[i].second;
    }
    return key + '}';
}

std::string gen_v2rayn_outbound(const std::vector<Proxy>& proxies, const std::vector<Balancer>& balancers,
                               bool force_balancer) {
    std::string server_links, group_links;
    std::vector<std::string> node_ids;
    std::unordered_map<std::string, size_t> outbound_nodes;
    std::unordered_map<std::string_view, size_t> named_nodes;
    size_t group_count = 0;
    auto add_node = [&](std::string_view name, std::string_view outbound) {
        const auto position = node_ids.size();
        if (auto key = outbound_identity(outbound); !key.empty()) {
            const auto [it, inserted] = outbound_nodes.try_emplace(std::move(key), position);
            if (!inserted) return it->second;
        }
        node_ids.push_back(std::format("node-{}", position + 1));
        append_v2rayn_outbound(server_links, node_ids.back(), name, outbound);
        return position;
    };
    auto add_group = [&](std::string_view name, V2raynLoad load, const std::vector<size_t>& members) {
        if (members.empty()) return;
        std::string ids;
        for (auto member : members) {
            if (!ids.empty()) ids += ',';
            ids += node_ids[member];
        }
        // CustomOutboundObj arrays describe chains, not load balancing. The
        // importer reads the whole list before remapping these ChildItems IDs.
        append_internal_link(group_links, "v2rayn://policygroup/",
            std::format("{{\"ConfigVersion\":4,\"ConfigType\":101,\"CoreType\":2,"
                        "\"IndexId\":\"group-{}\",\"Remarks\":{},\"ProtoExtraObj\":{{"
                        "\"GroupType\":\"PolicyGroup\",\"MultipleLoad\":{},\"ChildItems\":{}}}}}",
                        ++group_count, json_quote(name), static_cast<int>(load), json_quote(ids)));
    };

    for (const auto& p : proxies) {
        const std::string_view name = p.name[0] ? p.name : p.server;
        if (is_custom_xray_server(p.xray_outbound)) {
            named_nodes.try_emplace(p.name, add_node(name, p.xray_outbound));
        } else if (valid_endpoint(p) && (v2rayn_type(p.protocol).number || std::string_view(p.protocol) == "hysteria")) {
            named_nodes.try_emplace(p.name, add_node(name, format_xray_proxy_outbound(p, sanitize_json(name), "")));
        }
    }

    for (const auto& b : balancers) {
        if (b.xray_config.empty()) {
            if (std::string_view(b.type) == "select") continue; // Manual selectors aren't balancers.
            std::vector<size_t> members;
            for (const auto& name : b.proxies) {
                if (const auto it = named_nodes.find(name); it != named_nodes.end() &&
                    std::ranges::find(members, it->second) == members.end()) members.push_back(it->second);
            }
            add_group(b.name, v2rayn_load(b.type), members);
            continue;
        }

        // Use the group's source-local outbounds, not the normalized node
        // list: it may omit balancer-only servers or contain conflicting tags.
        const auto outbounds = json_array_items(json_extract_member(b.xray_config, "outbounds"));
        const auto routing = json_extract_object(b.xray_config, "routing");
        const auto groups = json_array_items(json_extract_member(routing, "balancers"));
        for (const auto group : groups) {
            std::vector<std::string> selectors;
            for (auto value : json_array_items(json_extract_member(group, "selector"))) {
                if (value.starts_with('"') && value.size() > 2) {
                    selectors.push_back(decode_json_string(value.substr(1, value.size() - 2)));
                }
            }
            std::vector<size_t> members;
            for (auto outbound : outbounds) {
                const auto tag = json_member_string(outbound, "tag");
                if (std::ranges::any_of(selectors, [&](const auto& prefix) { return tag.starts_with(prefix); }) &&
                    is_custom_xray_server(outbound)) {
                    const auto member = add_node(tag, outbound);
                    if (std::ranges::find(members, member) == members.end()) members.push_back(member);
                }
            }
            const auto strategy = json_member_string(json_extract_object(group, "strategy"), "type");
            const auto tag = json_member_string(group, "tag");
            add_group(groups.size() == 1 || tag.empty() ? std::string_view(b.name) : std::string_view(tag),
                      v2rayn_load(strategy), members);
        }
    }

    if (force_balancer) {
        std::vector<size_t> members;
        for (size_t i = 0; i < node_ids.size(); ++i) members.push_back(i);
        add_group("Auto", V2raynLoad::least_ping, members);
    }
    return group_links + server_links;
}

} // namespace

std::string generate_target(std::string_view target, const std::vector<Proxy>& proxies,
                            const std::vector<Balancer>& balancers, const std::vector<Rule>& rules,
                            bool force_balancer, std::string_view remarks) {
    if (target == "clash") return gen_clash(proxies, rules, balancers, force_balancer);
    if (target == "singbox-pc" || target == "sing-box-pc") return gen_singbox(proxies, "pc", rules, balancers, force_balancer);
    if (target == "singbox-android" || target == "sing-box-android") return gen_singbox(proxies, "android", rules, balancers, force_balancer);
    if (target == "xray-one" || target == "xray-json" || target == "v2ray-json") return gen_xray(proxies, remarks, rules);
    if (target == "xray-jsons") return gen_xray_jsons(proxies, balancers, rules);
    if (target == "xray" || target == "v2ray") return gen_v2ray(proxies);
    if (target == "v2rayn") return gen_v2rayn(proxies);
    if (target == "throne") return gen_throne(proxies);
    if (target == "throne_json") return gen_throne_json(proxies);
    if (target == "v2rayn_outbound") return gen_v2rayn_outbound(proxies, balancers, force_balancer);
    throw std::invalid_argument("Unsupported conversion target");
}
