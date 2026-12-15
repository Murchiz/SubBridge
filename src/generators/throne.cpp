#include "internal.h"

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
    out.reserve(proxies.size() * 512);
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
        (!p.cipher.empty() && p.cipher != "none") || !singbox_transport ||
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
            if (const int alter_id = vmess_alter_id(p); alter_id > 0) {
                out += std::format(",\"alter_id\":{}", alter_id);
            }
        }
    } else {
        add_json_string(out, "password", p.uuid);
        if (type == "shadowsocks") add_json_string(out, "method", cipher_or(p, "aes-128-gcm"));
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
    out.reserve(proxies.size() * 512);
    for (const auto& p : proxies) {
        if (!valid_endpoint(p)) continue;
        const auto profile = throne_server(p, p.name[0] ? p.name : p.server);
        if (!profile.empty()) append_internal_link(out, "throne://add/", profile);
    }
    return out;
}
