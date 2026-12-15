#include "internal.h"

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

void append_v2rayn_outbound(std::string& out, std::string_view id, std::string_view name, std::string_view outbound) {
    append_internal_link(out, "v2rayn://outbound/",
        std::format("{{\"ConfigVersion\":4,\"ConfigType\":13,\"CoreType\":2,"
                    "\"IndexId\":{},\"Remarks\":{},\"CustomOutboundObj\":{}}}",
                    json_quote(id), json_quote(name), outbound));
}

std::string gen_v2rayn(const std::vector<Proxy>& proxies) {
    std::string out;
    out.reserve(proxies.size() * 512);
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
            add_json_string(protocol, "VlessEncryption", cipher_or(p, "none"));
        } else if (type.name == "vmess") {
            add_json_string(protocol, "AlterId", p.alterId[0] ? p.alterId : "0");
            add_json_string(protocol, "VmessSecurity", cipher_or(p, "auto"));
        } else if (type.name == "shadowsocks") {
            add_json_string(protocol, "SsMethod", cipher_or(p, "aes-128-gcm"));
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
