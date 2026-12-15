#include "common.h"

Proxy parse_xray_outbound_obj(std::string_view outbound, std::string_view default_name) {
    Proxy p{};

    std::string proto = json_member_string(outbound, "protocol");
    const bool native_xray = !proto.empty();
    if (proto.empty()) proto = json_member_string(outbound, "type");

    // Skip non-proxy outbounds
    if (proto.empty() || proto == "freedom" || proto == "blackhole" || proto == "dns" ||
        proto == "direct" || proto == "block" || proto == "reject" || proto == "selector" ||
        proto == "urltest" || proto == "mixed" || proto == "tun") {
        return p;
    }

    const auto stream = json_extract_object(outbound, "streamSettings");
    const auto settings = json_extract_object(outbound, "settings");
    if (native_xray && !settings.empty()) p.xray_outbound = outbound;
    const auto hysteria = json_extract_object(stream, "hysteriaSettings");
    const bool native_hysteria2 = proto == "hysteria" &&
        (json_extract_member(settings, "version") == "2" || json_extract_member(hysteria, "version") == "2");
    if (native_hysteria2) {
        proto = "hysteria2";
        p.xray_stream_settings = stream;
    }
    safe_strncpy(p.protocol, proto.c_str());
    p.finalmask = json_extract_object(stream, "finalmask");

    std::string tag = json_member_string(outbound, "tag");
    if (!tag.empty() && tag != "proxy") {
        safe_strncpy(p.name, tag.c_str());
    } else if (!default_name.empty()) {
        std::string def_name(default_name);
        safe_strncpy(p.name, def_name.c_str());
    } else if (!tag.empty()) {
        safe_strncpy(p.name, tag.c_str());
    }

    // Keep endpoint fields scoped to the outbound and its protocol settings;
    // masks and transport options may have their own addresses or passwords.
    auto first_object = [](std::string_view parent, std::string_view key) {
        const auto array = json_extract_member(parent, key);
        return array.starts_with('[') ? json_value_prefix(array.substr(1)) : std::string_view{};
    };
    auto server_settings = first_object(settings, "vnext");
    if (server_settings.empty()) server_settings = first_object(settings, "servers");
    const auto user_settings = first_object(server_settings, "users");
    auto endpoint_string = [&](std::string_view key) -> std::string {
        for (auto object : {outbound, settings, server_settings, user_settings}) {
            auto value = json_member_string(object, key);
            if (!value.empty()) return value;
        }
        return {};
    };
    auto endpoint_port = [&](std::string_view key) {
        for (auto object : {outbound, settings, server_settings}) {
            auto digits = json_extract_member(object, key);
            if (digits.empty()) continue;
            if (digits.starts_with('"')) digits = digits.substr(1, digits.size() - 2);
            return parse_port(digits);
        }
        return 0;
    };
    std::string server = endpoint_string("address");
    if (server.empty()) server = endpoint_string("server");
    safe_strncpy(p.server, server.c_str());

    // Port
    p.port = endpoint_port("port");
    if (p.port == 0) p.port = endpoint_port("server_port");
    if (p.server[0] && !p.port) return {};

    // UUID / Password / Auth
    std::string id = json_member_string(hysteria, "auth");
    if (id.empty()) id = endpoint_string("id");
    if (id.empty()) id = endpoint_string("uuid");
    if (id.empty()) id = endpoint_string("auth");
    if (id.empty()) id = endpoint_string("password");
    if (id.empty()) id = endpoint_string("auth_str");
    safe_strncpy(p.uuid, id.c_str());

    // Flow
    std::string flow = endpoint_string("flow");
    safe_strncpy(p.flow, flow.c_str());

    // Cipher / Security
    std::string cipher = endpoint_string("encryption");
    if (cipher.empty()) cipher = endpoint_string("method");
    if (cipher.empty()) cipher = endpoint_string("cipher");
    if (proto == "vmess") {
        auto user = native_xray ? (user_settings.empty() ? settings : user_settings) : outbound;
        if (cipher.empty()) cipher = json_member_string(user, "security");
        auto alter_id = json_extract_member(user, native_xray ? "alterId" : "alter_id");
        if (alter_id.starts_with('"')) alter_id = alter_id.substr(1, alter_id.size() - 2);
        safe_strncpy(p.alterId, std::string(alter_id).c_str());
    }
    safe_strncpy(p.cipher, cipher.c_str());

    // Network / Type
    const auto singbox_transport = json_extract_object(outbound, "transport");
    std::string net = json_member_string(stream, "network");
    if (net.empty()) net = json_member_string(outbound, "network");
    if (net.empty()) net = json_member_string(singbox_transport, "type");
    if (net.empty()) {
        if (!json_extract_object(stream, "grpcSettings").empty()) net = "grpc";
        else if (!json_extract_object(stream, "wsSettings").empty()) net = "ws";
        else if (!json_extract_object(stream, "xhttpSettings").empty()) net = "xhttp";
        else net = "tcp";
    }
    safe_strncpy(p.type, net.c_str());

    // Security / TLS / Reality
    auto tls = json_extract_object(stream, "tlsSettings");
    if (tls.empty()) {
        tls = json_extract_object(outbound, "tls"); // sing-box
        if (json_extract_member(tls, "enabled") == "false") tls = {};
    }
    auto reality = json_extract_object(stream, "realitySettings");
    if (reality.empty()) reality = json_extract_object(tls, "reality");
    std::string sec = json_member_string(stream, "security");
    if (sec.empty() && !reality.empty()) sec = "reality";
    if (sec.empty() && !tls.empty()) sec = "tls";
    if (sec.empty() && (native_xray || proto != "vmess")) sec = json_member_string(outbound, "security");
    if (sec.empty()) sec = json_member_string(outbound, "tls");
    if (sec.empty() && (proto == "trojan" || proto == "hysteria" || proto == "hysteria2")) sec = "tls";
    safe_strncpy(p.security, sec.c_str());

    auto insecure = json_extract_member(tls, "allowInsecure");
    if (insecure.empty()) insecure = json_extract_member(tls, "insecure");
    p.allow_insecure = insecure.starts_with('"') ? parse_insecure(json_string_value(insecure)) : parse_insecure(insecure);
    if (p.allow_insecure == true) {
        for (auto key : {"pinnedPeerCertSha256", "pinnedPeerCertificateChainSha256",
                         "pinnedPeerCertificatePublicKeySha256", "verifyPeerCertByName",
                         "verifyPeerCertInNames", "certificate_public_key_sha256"}) {
            if (!json_extract_member(tls, key).empty()) {
                p.allow_insecure.reset();
                break;
            }
        }
    }

    const auto tls_config = sec == "reality" && !reality.empty() ? reality : tls;

    // SNI / ServerName
    std::string sni = json_member_string(tls_config, "serverName");
    if (sni.empty()) sni = json_member_string(tls_config, "server_name");
    if (sni.empty()) sni = endpoint_string("serverName");
    if (sni.empty()) sni = endpoint_string("servername");
    if (sni.empty()) sni = endpoint_string("server_name");
    if (sni.empty()) sni = endpoint_string("sni");
    if (sni.empty()) sni = endpoint_string("peer");
    safe_strncpy(p.sni, sni.c_str());

    // Fingerprint
    std::string fp = json_member_string(tls_config, "fingerprint");
    if (fp.empty()) fp = json_member_string(json_extract_object(tls, "utls"), "fingerprint");
    if (fp.empty()) fp = json_member_string(outbound, "fp");
    if (fp.empty()) fp = json_member_string(outbound, "fingerprint");
    safe_strncpy(p.fp, fp.c_str());

    // Reality public key & short ID
    std::string pbk = json_member_string(reality, "password");
    if (pbk.empty()) pbk = json_member_string(reality, "publicKey");
    if (pbk.empty()) pbk = json_member_string(reality, "public_key");
    if (pbk.empty()) pbk = endpoint_string("pbk");
    safe_strncpy(p.pbk, pbk.c_str());

    std::string sid = json_member_string(reality, "shortId");
    if (sid.empty()) sid = json_member_string(reality, "short_id");
    if (sid.empty()) sid = endpoint_string("sid");
    safe_strncpy(p.sid, sid.c_str());

    if (!pbk.empty()) {
        safe_strncpy(p.security, "reality");
    }

    auto transport = json_extract_object(stream, net + "Settings");
    if (transport.empty()) transport = singbox_transport;
    auto transport_string = [&](std::string_view key) {
        std::string value = json_extract_string(transport, key);
        return value.empty() ? endpoint_string(key) : value;
    };
    // Path / ServiceName
    std::string path = transport_string("serviceName");
    if (path.empty()) path = transport_string("service_name");
    if (path.empty()) path = transport_string("service-name");
    if (path.empty()) path = transport_string("grpc-service-name");
    if (path.empty()) path = transport_string("path");
    if (path.empty()) path = transport_string("ws-path");
    safe_strncpy(p.path, path.c_str());

    // Host
    std::string host = transport_string("host");
    if (host.empty()) host = transport_string("Host");
    if (host.empty()) host = json_member_string(json_extract_object(transport, "headers"), "Host");
    if (host.empty() && net == "grpc") host = transport_string("authority");
    safe_strncpy(p.host, host.c_str());

    // ALPN
    auto alpn = json_extract_member(tls_config, "alpn");
    if (alpn.empty()) alpn = json_extract_member(outbound, "alpn");
    std::string alpn_result = json_string_value(alpn);
    if (alpn.starts_with('[')) {
        alpn.remove_prefix(1);
        while (true) {
            auto start = alpn.find_first_not_of(" \t\r\n,");
            if (start == std::string_view::npos || alpn[start] != '"') break;
            alpn.remove_prefix(start);
            auto item = json_value_prefix(alpn);
            if (item.empty()) break;
            if (!alpn_result.empty()) alpn_result += ",";
            alpn_result += json_string_value(item);
            alpn.remove_prefix(item.size());
        }
    }
    safe_strncpy(p.alpn, alpn_result.c_str());

    // Extra / mode (xhttp)
    std::string mode = transport_string("mode");
    if (mode.empty() && net == "grpc" && json_extract_member(transport, "multiMode") == "true") mode = "multi";
    safe_strncpy(p.mode, mode.c_str());

    auto extra = json_extract_object(transport, "extra");
    if (extra.empty()) extra = json_extract_object(outbound, "extra");
    safe_strncpy(p.extra, std::string(extra).c_str());
    if (!native_xray && (proto == "hysteria2" || proto == "hy2")) {
        const auto obfs = json_extract_object(outbound, "obfs");
        safe_strncpy(p.obfs, json_member_string(obfs, "type").c_str());
        safe_strncpy(p.obfs_pass, json_member_string(obfs, "password").c_str());
    }

    return p;
}

Proxy parse_xray_json(std::string_view obj) {
    std::string remarks = json_extract_string(obj, "remarks");
    if (remarks.empty()) remarks = json_extract_string(obj, "ps");

    for (auto outbound : json_objects(json_extract_member(obj, "outbounds"))) {
        Proxy p = parse_xray_outbound_obj(outbound, remarks);
        if (p.protocol[0] != '\0') return p;
    }
    return parse_xray_outbound_obj(obj, remarks);
}

std::vector<Rule> parse_xray_rules(std::string_view json) {
    if (json.contains("rules:") && !json.contains("\"routing\"") && !json.contains("\"rules\"")) {
        return parse_clash_rules(json);
    }

    std::vector<Rule> rules;
    for (auto config : json_objects(json)) {
        auto routing = json_extract_object(config, "routing");
        if (routing.empty()) routing = json_extract_object(config, "route");
        if (routing.empty()) routing = config;
        const auto entries = json_extract_member(routing, "rules");
        if (!entries.starts_with('[')) continue;
        for (auto rule_obj : json_objects(entries)) {
            Rule r{};
            std::string tag = json_extract_string(rule_obj, "outboundTag");
            if (tag.empty()) tag = json_extract_string(rule_obj, "outbound");
            safe_strncpy(r.outbound, tag.c_str());

            r.domains = json_extract_string_array(rule_obj, "domain");
            r.ips = json_extract_string_array(rule_obj, "ip");
            r.protocols = json_extract_string_array(rule_obj, "protocol");
            r.port = json_extract_string(rule_obj, "port");
            if (r.port.empty()) {
                int p = json_extract_int(rule_obj, "port");
                if (p > 0) r.port = std::to_string(p);
            }
            r.network = json_extract_string(rule_obj, "network");

            if (r.outbound[0] || !r.domains.empty() || !r.ips.empty() || !r.protocols.empty() || !r.port.empty()) {
                rules.push_back(std::move(r));
            }
        }
        break;
    }
    return rules;
}
