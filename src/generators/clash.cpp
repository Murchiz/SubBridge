#include "common.h"

std::string gen_clash(const std::vector<Proxy>& proxies, const std::vector<Rule>& rules, const std::vector<Balancer>& balancers, bool force_balancer) {
    std::string out = "mixed-port: 7890\n"
                      "socks-port: 7891\n"
                      "allow-lan: true\n"
                      "mode: rule\n"
                      "log-level: info\n"
                      "proxies:\n";
    std::string proxy_names;
    out.reserve(out.size() + proxies.size() * 320);
    proxy_names.reserve(proxies.size() * 20);
    for (const auto& p : proxies) {
        if (!p.protocol[0]) continue;

        std::string s_name = sanitize_json(p.name);
        proxy_names += "      - ";
        proxy_names += s_name;
        proxy_names += '\n';

        std::format_to(std::back_inserter(out), "  - name: {}\n"
                           "    type: {}\n"
                           "    server: {}\n"
                           "    port: {}\n",
                           s_name, is_hysteria2(p.protocol) ? "hysteria2" : p.protocol, std::string_view(p.server), p.port);

        std::string_view proto = p.protocol;
        if (proto == "vless" || proto == "vmess") {
            out += "    uuid: ";
            out += p.uuid;
            out += '\n';
            if (proto == "vmess") {
                out += std::format("    alterId: {}\n    cipher: {}\n", vmess_alter_id(p),
                                   json_quote(cipher_or(p, "auto")));
            }
            if (proto == "vless") {
                out += "    udp: true\n"
                       "    packet-encoding: xudp\n";
                if (p.flow[0]) {
                    out += std::format("    flow: {}\n", std::string_view(p.flow));
                }
                if (!p.cipher.empty() && p.cipher != "none") {
                    out += std::format("    encryption: \"{}\"\n", sanitize_json(p.cipher));
                }
            }
        } else if (proto == "trojan") {
            out += std::format("    password: {}\n"
                               "    udp: true\n", std::string_view(p.uuid));
        } else if (is_hysteria(proto)) {
            out += std::format("    {}: {}\n", is_hysteria2(proto) ? "password" : "auth_str", std::string_view(p.uuid));
            if (p.obfs[0]) out += std::format("    obfs: {}\n", std::string_view(p.obfs));
            if (!p.obfs_pass.empty()) {
                out += std::format("    {}: {}\n", is_hysteria2(proto) ? "obfs-password" : "obfs-parameter", std::string_view(p.obfs_pass));
            }
            out += std::format("    up: {}\n"
                               "    down: {}\n",
                               std::string_view(p.up[0] ? p.up : "100 Mbps"),
                               std::string_view(p.down[0] ? p.down : "100 Mbps"));
        }

        std::string_view net = p.type;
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
            std::format_to(std::back_inserter(out), "    ws-opts:\n"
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
            if (!p.extra.empty()) out += std::format("      extra: {}\n", p.extra);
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
