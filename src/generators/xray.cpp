#include "common.h"

static void append_xray_outbound(std::string& out, const Proxy& p, std::string_view tag,
                                 std::string_view indent, bool flat_vless = false) {
    std::string proto = p.protocol;
    const bool hy2 = is_hysteria2(proto);
    if (proto == "hysteria") {
        throw std::invalid_argument("Hysteria 1 is not supported by Xray JSON targets; use a Hysteria-capable target.");
    }
    if (hy2) proto = "hysteria";
    else if (proto == "ss") proto = "shadowsocks";
    else if (proto == "https") proto = "http";
    else if (proto == "socks5") proto = "socks";

    std::format_to(std::back_inserter(out), "{}{{\n"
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
                           sanitize_json(cipher_or(p, "none")));
        if (p.flow[0]) out += std::format(", \"flow\": \"{}\"", sanitize_json(p.flow));
        out += "}";
    } else if (proto == "vless" || proto == "vmess") {
        std::format_to(std::back_inserter(out), "{}  \"settings\": {{\n"
                           "{}    \"vnext\": [\n"
                           "{}      {{\n"
                           "{}        \"address\": \"{}\",\n"
                           "{}        \"port\": {},\n"
                           "{}        \"users\": [\n"
                           "{}          {{\n"
                           "{}            \"id\": \"{}\"",
                           indent, indent, indent, indent, sanitize_json(p.server), indent, p.port, indent, indent, indent, sanitize_json(p.uuid));
        if (proto == "vless") {
            out += ",\n";
            out += indent;
            out += "            \"encryption\": ";
            append_json_string(out, cipher_or(p, "none"));
            if (p.flow[0]) out += std::format(",\n{}            \"flow\": \"{}\"", indent, sanitize_json(p.flow));
        } else if (proto == "vmess") {
            int alt = vmess_alter_id(p);
            out += std::format(",\n{}            \"alterId\": {},\n{}            \"security\": \"{}\"",
                               indent, alt, indent, sanitize_json(cipher_or(p, "auto")));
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
                           "{}  }}", indent, indent, indent, indent, sanitize_json(p.server), indent, p.port, indent, sanitize_json(cipher_or(p, "aes-128-gcm")), indent, sanitize_json(p.uuid), indent, indent, indent);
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
        return;
    }
    if (flat_vless) {
        // Throne's typed Xray VLESS profile uses a flat endpoint, but reads
        // the Xray transport and security settings in their original shape.
        const auto mux = json_extract_object(p.xray_outbound, "mux");
        if (!mux.empty()) out += std::format(",\n  \"mux\": {}", mux);
        const auto stream = json_extract_object(p.xray_outbound, "streamSettings");
        if (!stream.empty()) {
            out += std::format(",\n  \"streamSettings\": {}\n}}", stream);
            return;
        }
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
        if (!p.extra.empty()) {
            out += std::format(",\n{}      \"extra\": {}", indent, p.extra);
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
}

std::string format_xray_proxy_outbound(const Proxy& p, std::string_view tag, std::string_view indent,
                                       bool flat_vless) {
    std::string out;
    append_xray_outbound(out, p, tag, indent, flat_vless);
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

    out.reserve(out.size() + proxies.size() * 640 + 256);
    bool first_out = true;
    for (size_t i = 0; i < proxies.size(); i++) {
        const auto& p = proxies[i];
        if (!p.protocol[0]) continue;

        if (!first_out) out += ",\n";
        first_out = false;

        std::string tag = (i == 0 && proxies.size() == 1) ? "proxy" : (p.name[0] ? sanitize_json(p.name) : std::format("proxy_{}", i + 1));
        append_xray_outbound(out, p, tag, "    ");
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
        append_xray_outbound(out, *member_proxies[m], tag, "      ");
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
