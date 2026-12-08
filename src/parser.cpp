#include "parser.h"
#include "utils.h"
#include "safe_crt.h"
#include <cstring>
#include <cctype>
#include <charconv>
#include <algorithm>
#include <string_view>
#include <format>

namespace {

inline bool iequals(std::string_view a, std::string_view b) noexcept {
    return std::ranges::equal(a, b, [](char x, char y) {
        return std::tolower(static_cast<unsigned char>(x)) == std::tolower(static_cast<unsigned char>(y));
    });
}

std::optional<bool> parse_insecure(std::string_view value) {
    if (value == "1" || iequals(value, "true")) return true;
    if (value == "0" || iequals(value, "false")) return false;
    return std::nullopt;
}

std::string json_string_value(std::string_view value) {
    return value.starts_with('"') ? decode_json_string(value.substr(1, value.size() - 2)) : "";
}

std::vector<std::string_view> json_objects(std::string_view list) {
    std::vector<std::string_view> objects;
    while (true) {
        const auto start = list.find_first_not_of(" \t\r\n,[");
        if (start == std::string_view::npos || list[start] != '{') break;
        list.remove_prefix(start);
        const auto object = json_value_prefix(list);
        if (object.empty()) break;
        objects.push_back(object);
        list.remove_prefix(object.size());
    }
    return objects;
}

} // namespace

Proxy parse_uri(std::string_view uri) {
    Proxy p{};
    size_t scheme_pos = uri.find("://");
    if (scheme_pos == std::string_view::npos) return p;
    std::string_view scheme = uri.substr(0, scheme_pos);
    safe_strncpy(p.protocol, std::string(scheme).c_str());

    if (scheme == "vless" || scheme == "trojan" || scheme == "hysteria2" || scheme == "hy2" || scheme == "hysteria") {
        if (scheme == "hy2") {
            safe_strncpy(p.protocol, "hysteria2");
        }
        bool has_certificate_check = false;
        if (scheme != "vless") safe_strncpy(p.security, "tls");
        size_t at_pos = uri.find('@', scheme_pos + 3);
        size_t hostport_start = scheme_pos + 3;
        if (at_pos != std::string_view::npos) {
            std::string uuid = std::string(uri.substr(scheme_pos + 3, at_pos - (scheme_pos + 3)));
            safe_strncpy(p.uuid, uuid.c_str());
            hostport_start = at_pos + 1;
        }

        size_t q_pos = uri.find('?', hostport_start);
        size_t hash_pos = uri.find('#', hostport_start);
        if (hash_pos == std::string_view::npos) hash_pos = uri.length();
        size_t hostport_end = (q_pos != std::string_view::npos && q_pos < hash_pos) ? q_pos : hash_pos;

        std::string_view hostport = uri.substr(hostport_start, hostport_end - hostport_start);
        size_t colon_pos = hostport.find(':');
        if (colon_pos != std::string_view::npos) {
            std::string server = std::string(hostport.substr(0, colon_pos));
            safe_strncpy(p.server, server.c_str());
            std::from_chars(hostport.data() + colon_pos + 1, hostport.data() + hostport.size(), p.port);
        }

        if (hash_pos < uri.length()) {
            std::string name_decoded = url_decode(uri.substr(hash_pos + 1));
            safe_strncpy(p.name, name_decoded.c_str());
        }

        if (q_pos != std::string_view::npos && q_pos < hash_pos) {
            std::string_view qs = uri.substr(q_pos + 1, hash_pos - (q_pos + 1));
            size_t start = 0;
            while (start < qs.length()) {
                size_t amp = qs.find('&', start);
                if (amp == std::string_view::npos) amp = qs.length();
                std::string_view kv = qs.substr(start, amp - start);
                size_t eq = kv.find('=');
                if (eq != std::string_view::npos) {
                    std::string_view k = kv.substr(0, eq);
                    std::string v = url_decode(kv.substr(eq + 1));
                    while (!v.empty() && (v.back() == '\r' || v.back() == '\n' || v.back() == ' ')) v.pop_back();

                    if (k == "type") { safe_strncpy(p.type, v.c_str()); }
                    else if (k == "security") { safe_strncpy(p.security, v.c_str()); }
                    else if (k == "sni" || k == "peer") { safe_strncpy(p.sni, v.c_str()); }
                    else if (k == "fp" || k == "fingerprint") { safe_strncpy(p.fp, v.c_str()); }
                    else if (k == "insecure" || k == "allowInsecure" || k == "allow_insecure") {
                        if (auto insecure = parse_insecure(v)) p.allow_insecure = insecure;
                    }
                    else if (k == "pbk") { safe_strncpy(p.pbk, v.c_str()); }
                    else if (k == "sid") { safe_strncpy(p.sid, v.c_str()); }
                    else if (k == "flow") { safe_strncpy(p.flow, v.c_str()); }
                    else if (k == "path") { safe_strncpy(p.path, v.c_str()); }
                    else if (k == "host" || k == "authority") { safe_strncpy(p.host, v.c_str()); }
                    else if (k == "alpn") { safe_strncpy(p.alpn, v.c_str()); }
                    else if (k == "serviceName") { safe_strncpy(p.path, v.c_str()); }
                    else if (k == "mode") { safe_strncpy(p.mode, v.c_str()); }
                    else if (k == "encryption") { safe_strncpy(p.cipher, v.c_str()); }
                    else if (k == "headerType") { safe_strncpy(p.type, v.c_str()); }
                    else if (k == "obfs") { safe_strncpy(p.obfs, v.c_str()); }
                    else if (k == "obfs-password" || k == "obfs-param" || k == "obfsParam" || k == "obfsparam") { safe_strncpy(p.obfs_pass, v.c_str()); }
                    else if (k == "up" || k == "upmbps") { safe_strncpy(p.up, v.c_str()); }
                    else if (k == "down" || k == "downmbps") { safe_strncpy(p.down, v.c_str()); }
                    else if (k == "auth") { safe_strncpy(p.uuid, v.c_str()); }
                    else if (k == "extra") {
                        safe_strncpy(p.extra, v.c_str());
                    }
                    else if (k == "fm" || k == "finalmask") {
                        const auto start = v.find_first_not_of(" \t\r\n");
                        const auto object = json_value_prefix(v);
                        if (object.starts_with('{') &&
                            v.find_first_not_of(" \t\r\n", start + object.size()) == std::string_view::npos) {
                            p.finalmask = object;
                        }
                    }
                    else if (k == "pinSHA256" || k == "pcs" || k == "vcn") {
                        has_certificate_check |= !v.empty();
                    }
                    else if (k != "uuid" && k != "port" && k != "name") {
                        std::string kebab;
                        for (char c : k) {
                            if (isupper(static_cast<unsigned char>(c))) {
                                kebab += '-';
                                kebab += static_cast<char>(tolower(static_cast<unsigned char>(c)));
                            } else {
                                kebab += c;
                            }
                        }
                        std::string v_json;
                        if (v == "true" || v == "false" || (!v.empty() && v.find_first_not_of("0123456789-") == std::string::npos)) {
                            v_json = v;
                        } else {
                            v_json = std::format("\"{}\"", sanitize_json(v));
                        }
                        
                        if (p.extra[0] == '\0') {
                            safe_strncpy(p.extra, "{");
                        } else {
                            p.extra[strlen(p.extra) - 1] = ',';
                        }
                        std::string kv_json = std::format("\"{}\":{}}}", kebab, v_json);
                        safe_strncat(p.extra, kv_json.c_str());
                    }
                }
                start = amp + 1;
            }
        }
        // Do not turn a connection with a custom certificate check into an
        // unauthenticated one when the target cannot carry that check.
        if (has_certificate_check && p.allow_insecure == true) p.allow_insecure.reset();
    } else if (scheme == "vmess") {
        std::string_view b64 = uri.substr(scheme_pos + 3);
        std::string jstr = base64_decode(b64);
        auto get_json_str = [&](std::string_view key) {
            return json_member_string(jstr, key);
        };
        auto get_json_int = [&](std::string_view key) -> int {
            std::string k_pattern = std::format("\"{}\":", key);
            size_t kp = jstr.find(k_pattern);
            if (kp == std::string::npos) return 0;
            size_t st = kp + key.length() + 2;
            while (st < jstr.length() && (jstr[st] == ' ' || jstr[st] == ':')) st++;
            int v = 0;
            while (st < jstr.length() && std::isdigit(static_cast<unsigned char>(jstr[st]))) {
                v = v * 10 + (jstr[st] - '0');
                st++;
            }
            return v;
        };
        std::string ps_decoded = get_json_str("ps");
        safe_strncpy(p.name, ps_decoded.c_str());
        std::string server_decoded = get_json_str("add");
        safe_strncpy(p.server, server_decoded.c_str());
        p.port = get_json_int("port");
        if (p.port == 0) {
            std::string ps = get_json_str("port");
            if (!ps.empty()) std::from_chars(ps.data(), ps.data() + ps.size(), p.port);
        }
        std::string uuid_decoded = get_json_str("id");
        safe_strncpy(p.uuid, uuid_decoded.c_str());
        std::string type_decoded = get_json_str("net");
        safe_strncpy(p.type, type_decoded.c_str());
        std::string security_decoded = get_json_str("tls");
        safe_strncpy(p.security, security_decoded.c_str());
        std::string path_decoded = get_json_str("path");
        safe_strncpy(p.path, path_decoded.c_str());
        std::string host_decoded = get_json_str("host");
        safe_strncpy(p.host, host_decoded.c_str());
        std::string sni_decoded = get_json_str("sni");
        safe_strncpy(p.sni, sni_decoded.c_str());
        safe_strncpy(p.alpn, get_json_str("alpn").c_str());
        safe_strncpy(p.fp, get_json_str("fp").c_str());
        safe_strncpy(p.cipher, get_json_str("scy").c_str());
        auto alter_id = json_extract_member(jstr, "aid");
        if (alter_id.starts_with('"')) alter_id = alter_id.substr(1, alter_id.size() - 2);
        safe_strncpy(p.alterId, std::string(alter_id).c_str());
        const auto insecure = json_extract_member(jstr, "insecure");
        p.allow_insecure = insecure.starts_with('"') ? parse_insecure(json_string_value(insecure)) : parse_insecure(insecure);
        if (p.allow_insecure == true && (!get_json_str("pcs").empty() || !get_json_str("vcn").empty())) {
            p.allow_insecure.reset();
        }
    } else if (scheme == "ss") {
        auto body = uri.substr(scheme_pos + 3);
        if (const auto hash = body.find('#'); hash != std::string_view::npos) {
            safe_strncpy(p.name, url_decode(body.substr(hash + 1), false).c_str());
            body = body.substr(0, hash);
        }
        std::string decoded;
        if (!body.contains('@')) {
            decoded = base64_decode(body); // Legacy Base64 of method:password@server:port.
            body = decoded;
        }
        const auto at = body.rfind('@');
        if (at == std::string_view::npos) return {};
        auto user = decoded.empty() ? url_decode(body.substr(0, at), false) : decoded.substr(0, at);
        if (!user.contains(':')) user = base64_decode(user);
        const auto split = user.find(':');
        if (split == std::string::npos) return {};
        const auto endpoint = body.substr(at + 1);
        const auto host_port = endpoint.substr(0, endpoint.find_first_of("/?"));
        const auto colon = host_port.rfind(':');
        if (colon == std::string_view::npos) return {};
        auto host = host_port.substr(0, colon);
        if (host.starts_with('[') && host.ends_with(']')) host = host.substr(1, host.size() - 2);
        safe_strncpy(p.server, std::string(host).c_str());
        std::from_chars(host_port.data() + colon + 1, host_port.data() + host_port.size(), p.port);
        safe_strncpy(p.cipher, user.substr(0, split).c_str());
        safe_strncpy(p.uuid, user.substr(split + 1).c_str());
    }
    return p;
}

static Proxy parse_xray_outbound_obj(std::string_view outbound, std::string_view default_name) {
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
    auto endpoint_string = [&](std::string_view key) {
        std::string value = json_member_string(outbound, key);
        return value.empty() ? json_extract_string(settings, key) : value;
    };
    auto endpoint_port = [&](std::string_view key) {
        const auto value = json_extract_member(outbound, key);
        if (value.empty()) return json_extract_int(settings, key);
        std::string_view digits = value;
        if (digits.starts_with('"')) digits = digits.substr(1, digits.size() - 2);
        int port = 0;
        std::from_chars(digits.data(), digits.data() + digits.size(), port);
        return port;
    };
    std::string server = endpoint_string("address");
    if (server.empty()) server = endpoint_string("server");
    safe_strncpy(p.server, server.c_str());

    // Port
    p.port = endpoint_port("port");
    if (p.port == 0) p.port = endpoint_port("server_port");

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
        auto user = native_xray ? settings : outbound;
        if (native_xray) {
            const auto servers = json_array_items(json_extract_member(settings, "vnext"));
            if (!servers.empty()) {
                const auto users = json_array_items(json_extract_member(servers.front(), "users"));
                if (!users.empty()) user = users.front();
            }
        }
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

static bool is_yaml_node_key(std::string_view block, size_t pos) {
    const size_t dash = block.find_first_not_of(" \t");
    if (dash == std::string_view::npos || !block.substr(dash).starts_with("- ")) return false;
    const size_t first_key = block.find_first_not_of(" \t", dash + 2);
    if (first_key == std::string_view::npos) return false;
    size_t start = first_key;
    if (block[first_key] == '{') {
        int depth = 1;
        char quote = 0;
        start = first_key + 1;
        for (size_t i = start; i < pos; ++i) {
            const char ch = block[i];
            if (quote) {
                if (quote == '"' && ch == '\\') ++i;
                else if (ch == quote) quote = 0;
            } else if (ch == '"' || ch == '\'') quote = ch;
            else if (ch == '{' || ch == '[') ++depth;
            else if (ch == '}' || ch == ']') --depth;
            else if (ch == ',' && depth == 1) start = i + 1;
        }
        if (depth != 1) return false;
    } else {
        const auto newline = block.rfind('\n', pos);
        if (newline != std::string_view::npos) {
            start = block.find_first_not_of(" \t", newline + 1);
            if (start == std::string_view::npos || start - newline - 1 != first_key) return false;
        }
    }

    if (pos < start) return false;
    auto before_key = block.substr(start, pos - start);
    const auto nonspace = before_key.find_first_not_of(" \t\r\n");
    return nonspace == std::string_view::npos ||
        before_key.substr(nonspace) == "\"" || before_key.substr(nonspace) == "'";
}

static std::string yaml_get_val(std::string_view block, std::string_view key, bool node_only = false) {
    size_t pos = 0;
    while ((pos = block.find(key, pos)) != std::string_view::npos) {
        if (node_only && !is_yaml_node_key(block, pos)) {
            pos += key.length();
            continue;
        }
        if (pos > 0) {
            char prev = block[pos - 1];
            if (isalnum(static_cast<unsigned char>(prev)) || prev == '-' || prev == '_' || prev == '.') {
                pos += key.length();
                continue;
            }
        }
        size_t colon = block.find(':', pos + key.length());
        if (colon == std::string_view::npos) break;
        bool ok = true;
        for (size_t i = pos + key.length(); i < colon; i++) {
            if (block[i] != ' ' && block[i] != '\t' && block[i] != '"' && block[i] != '\'') {
                ok = false; break;
            }
        }
        if (!ok) { pos = colon + 1; continue; }

        size_t v_start = block.find_first_not_of(" \t", colon + 1);
        if (v_start == std::string_view::npos) return "";
        if (block[v_start] == '\r' || block[v_start] == '\n') return "";

        size_t v_end = block.find_first_of("\r\n,}", v_start);
        if (v_end == std::string_view::npos) v_end = block.length();

        std::string_view val = block.substr(v_start, v_end - v_start);
        while (!val.empty() && (val.back() == ' ' || val.back() == '\t')) val.remove_suffix(1);
        if (val.length() >= 2 && ((val.front() == '"' && val.back() == '"') || (val.front() == '\'' && val.back() == '\''))) {
            val = val.substr(1, val.length() - 2);
        }
        return std::string(val);
    }
    return "";
}

static Proxy parse_clash_node(std::string_view node_str) {
    Proxy p{};
    std::string name = yaml_get_val(node_str, "name");
    std::string type = yaml_get_val(node_str, "type");
    if (type.empty()) type = yaml_get_val(node_str, "protocol");
    std::string server = yaml_get_val(node_str, "server");
    if (server.empty()) server = yaml_get_val(node_str, "address");
    std::string port_str = yaml_get_val(node_str, "port");

    if (name.empty() || type.empty() || server.empty() || port_str.empty()) return p;

    safe_strncpy(p.name, name.c_str());
    safe_strncpy(p.server, server.c_str());
    std::from_chars(port_str.data(), port_str.data() + port_str.size(), p.port);

    std::string proto = type;
    if (proto == "ss") proto = "shadowsocks";
    else if (proto == "hy2") proto = "hysteria2";
    safe_strncpy(p.protocol, proto.c_str());

    std::string uuid = yaml_get_val(node_str, "uuid");
    if (uuid.empty()) uuid = yaml_get_val(node_str, "password");
    if (uuid.empty()) uuid = yaml_get_val(node_str, "auth-str");
    if (uuid.empty()) uuid = yaml_get_val(node_str, "auth_str");
    if (uuid.empty()) uuid = yaml_get_val(node_str, "auth");
    if (uuid.empty()) uuid = yaml_get_val(node_str, "token");
    if (uuid.empty()) uuid = yaml_get_val(node_str, "secret");
    safe_strncpy(p.uuid, uuid.c_str());

    std::string cipher = yaml_get_val(node_str, "cipher");
    if (cipher.empty()) cipher = yaml_get_val(node_str, "method");
    if (cipher.empty()) cipher = yaml_get_val(node_str, "encryption");
    safe_strncpy(p.cipher, cipher.c_str());

    std::string net = yaml_get_val(node_str, "network");
    if (net.empty()) net = yaml_get_val(node_str, "net");
    if (net.empty()) {
        if (node_str.contains("grpc-opts") || node_str.contains("grpc-service-name") || node_str.contains("service-name")) {
            net = "grpc";
        } else if (node_str.contains("ws-opts") || node_str.contains("ws-path")) {
            net = "ws";
        } else if (node_str.contains("xhttp-opts")) {
            net = "xhttp";
        } else if (node_str.contains("h2-opts")) {
            net = "h2";
        } else if (node_str.contains("http-opts")) {
            net = "http";
        } else {
            net = "tcp";
        }
    }
    safe_strncpy(p.type, net.c_str());

    std::string flow = yaml_get_val(node_str, "flow");
    safe_strncpy(p.flow, flow.c_str());

    std::string sni = yaml_get_val(node_str, "servername");
    if (sni.empty()) sni = yaml_get_val(node_str, "server-name");
    if (sni.empty()) sni = yaml_get_val(node_str, "server_name");
    if (sni.empty()) sni = yaml_get_val(node_str, "sni");
    if (sni.empty()) sni = yaml_get_val(node_str, "peer");
    safe_strncpy(p.sni, sni.c_str());

    std::string fp = yaml_get_val(node_str, "client-fingerprint");
    if (fp.empty()) fp = yaml_get_val(node_str, "client_fingerprint");
    if (fp.empty()) fp = yaml_get_val(node_str, "fp");
    safe_strncpy(p.fp, fp.c_str());

    std::string pbk = yaml_get_val(node_str, "public-key");
    if (pbk.empty()) pbk = yaml_get_val(node_str, "publicKey");
    if (pbk.empty()) pbk = yaml_get_val(node_str, "public_key");
    if (pbk.empty()) pbk = yaml_get_val(node_str, "pbk");
    safe_strncpy(p.pbk, pbk.c_str());

    std::string sid = yaml_get_val(node_str, "short-id");
    if (sid.empty()) sid = yaml_get_val(node_str, "shortId");
    if (sid.empty()) sid = yaml_get_val(node_str, "short_id");
    if (sid.empty()) sid = yaml_get_val(node_str, "sid");
    safe_strncpy(p.sid, sid.c_str());

    std::string path = yaml_get_val(node_str, "grpc-service-name");
    if (path.empty()) path = yaml_get_val(node_str, "grpc_service_name");
    if (path.empty()) path = yaml_get_val(node_str, "service-name");
    if (path.empty()) path = yaml_get_val(node_str, "service_name");
    if (path.empty()) path = yaml_get_val(node_str, "serviceName");
    if (path.empty()) path = yaml_get_val(node_str, "service");
    if (path.empty()) path = yaml_get_val(node_str, "path");
    if (path.empty()) path = yaml_get_val(node_str, "ws-path");
    safe_strncpy(p.path, path.c_str());

    std::string host = yaml_get_val(node_str, "Host");
    if (host.empty()) host = yaml_get_val(node_str, "host");
    safe_strncpy(p.host, host.c_str());

    std::string tls = yaml_get_val(node_str, "tls");
    std::string sec = yaml_get_val(node_str, "security");
    if (tls == "true" || tls == "1" || sec == "tls" || sec == "reality" || proto == "trojan" || proto == "hysteria" || proto == "hysteria2" || proto == "https" || !pbk.empty()) {
        if (!pbk.empty() || sec == "reality") safe_strncpy(p.security, "reality");
        else safe_strncpy(p.security, "tls");
    }
    p.allow_insecure = parse_insecure(yaml_get_val(node_str, "skip-cert-verify", true));
    if (p.allow_insecure == true &&
        (!yaml_get_val(node_str, "fingerprint", true).empty() || !yaml_get_val(node_str, "name-cert-verify", true).empty())) {
        p.allow_insecure.reset();
    }

    std::string obfs = yaml_get_val(node_str, "obfs");
    if (obfs.empty()) obfs = yaml_get_val(node_str, "plugin");
    safe_strncpy(p.obfs, obfs.c_str());

    std::string obfs_pass = yaml_get_val(node_str, "obfs-password");
    if (obfs_pass.empty()) obfs_pass = yaml_get_val(node_str, "obfs_password");
    if (obfs_pass.empty()) obfs_pass = yaml_get_val(node_str, "obfs-parameter");
    if (obfs_pass.empty()) obfs_pass = yaml_get_val(node_str, "obfsParam");
    if (obfs_pass.empty()) obfs_pass = yaml_get_val(node_str, "plugin-opts");
    safe_strncpy(p.obfs_pass, obfs_pass.c_str());

    std::string up = yaml_get_val(node_str, "up");
    if (up.empty()) up = yaml_get_val(node_str, "up_mbps");
    if (up.empty()) up = yaml_get_val(node_str, "up-mbps");
    if (up.empty()) up = yaml_get_val(node_str, "upmbps");
    safe_strncpy(p.up, up.c_str());

    std::string down = yaml_get_val(node_str, "down");
    if (down.empty()) down = yaml_get_val(node_str, "down_mbps");
    if (down.empty()) down = yaml_get_val(node_str, "down-mbps");
    if (down.empty()) down = yaml_get_val(node_str, "downmbps");
    safe_strncpy(p.down, down.c_str());

    size_t alpn_pos = node_str.find("alpn:");
    if (alpn_pos != std::string_view::npos) {
        size_t b_start = node_str.find_first_not_of(" \t", alpn_pos + 5);
        if (b_start != std::string_view::npos) {
            if (node_str[b_start] == '[') {
                size_t b_end = node_str.find(']', b_start);
                if (b_end != std::string_view::npos) {
                    std::string_view arr = node_str.substr(b_start + 1, b_end - b_start - 1);
                    std::string cleaned;
                    for (char ch : arr) {
                        if (ch != '"' && ch != '\'' && ch != ' ' && ch != '\t') cleaned += ch;
                    }
                    safe_strncpy(p.alpn, cleaned.c_str());
                }
            } else if (node_str[b_start] == '\r' || node_str[b_start] == '\n') {
                std::string alpns;
                size_t l_start = b_start;
                while (l_start < node_str.length()) {
                    size_t item = node_str.find("- ", l_start);
                    if (item == std::string_view::npos || item > l_start + 20) break;
                    size_t item_end = node_str.find_first_of("\r\n", item);
                    if (item_end == std::string_view::npos) item_end = node_str.length();
                    std::string_view entry = node_str.substr(item + 2, item_end - (item + 2));
                    while (!entry.empty() && (entry.back() == ' ' || entry.back() == '\t')) entry.remove_suffix(1);
                    if (entry.length() >= 2 && ((entry.front() == '"' && entry.back() == '"') || (entry.front() == '\'' && entry.back() == '\''))) {
                        entry = entry.substr(1, entry.length() - 2);
                    }
                    if (!entry.empty()) {
                        if (!alpns.empty()) alpns += ",";
                        alpns.append(entry);
                    }
                    l_start = item_end + 1;
                }
                if (!alpns.empty()) {
                    safe_strncpy(p.alpn, alpns.c_str());
                }
            }
        }
    }

    return p;
}

std::vector<Proxy> parse_clash_yaml(std::string_view yaml) {
    std::vector<Proxy> proxies;
    size_t p_start = yaml.find("proxies:");
    if (p_start == std::string_view::npos) return proxies;

    p_start += 8;
    if (p_start < yaml.length() && yaml[p_start] == '\r') p_start++;
    if (p_start < yaml.length() && yaml[p_start] == '\n') p_start++;

    size_t next_section = std::string_view::npos;
    size_t search_pos = p_start;
    while ((search_pos = yaml.find('\n', search_pos)) != std::string_view::npos) {
        search_pos++;
        if (search_pos < yaml.length() && isalpha(static_cast<unsigned char>(yaml[search_pos]))) {
            next_section = search_pos;
            break;
        }
    }
    size_t p_end = (next_section != std::string_view::npos) ? next_section : yaml.length();
    std::string_view block = yaml.substr(p_start, p_end - p_start);

    size_t search_start = 0;
    while (true) {
        size_t name_pos = block.find("- name:", search_start);
        if (name_pos == std::string_view::npos) {
            name_pos = block.find("- {", search_start);
            if (name_pos == std::string_view::npos) break;
        }

        size_t node_start = name_pos;
        while (node_start > 0 && (block[node_start - 1] == ' ' || block[node_start - 1] == '\t')) {
            node_start--;
        }

        size_t next_name_pos1 = block.find("- name:", name_pos + 4);
        size_t next_name_pos2 = block.find("- {", name_pos + 4);
        size_t next_name_pos = std::string_view::npos;
        if (next_name_pos1 != std::string_view::npos && next_name_pos2 != std::string_view::npos) {
            next_name_pos = (next_name_pos1 < next_name_pos2) ? next_name_pos1 : next_name_pos2;
        } else if (next_name_pos1 != std::string_view::npos) {
            next_name_pos = next_name_pos1;
        } else {
            next_name_pos = next_name_pos2;
        }

        size_t next_node_start = block.length();
        if (next_name_pos != std::string_view::npos) {
            next_node_start = next_name_pos;
            while (next_node_start > node_start && (block[next_node_start - 1] == ' ' || block[next_node_start - 1] == '\t')) {
                next_node_start--;
            }
        }

        std::string_view node_str = block.substr(node_start, next_node_start - node_start);
        Proxy p = parse_clash_node(node_str);
        if (p.protocol[0]) {
            proxies.push_back(p);
        }

        if (next_name_pos == std::string_view::npos) break;
        search_start = next_name_pos;
    }
    return proxies;
}

std::vector<Rule> parse_clash_rules(std::string_view yaml) {
    std::vector<Rule> rules;
    size_t r_pos = yaml.find("rules:");
    if (r_pos == std::string_view::npos) return rules;

    r_pos += 6;
    size_t search_pos = r_pos;
    while (search_pos < yaml.length()) {
        size_t nl = yaml.find('\n', search_pos);
        if (nl == std::string_view::npos) nl = yaml.length();
        std::string_view line = yaml.substr(search_pos, nl - search_pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);

        size_t dash = line.find("- ");
        if (dash != std::string_view::npos) {
            std::string_view r_str = line.substr(dash + 2);
            while (!r_str.empty() && (r_str.front() == ' ' || r_str.front() == '\t')) r_str.remove_prefix(1);
            while (!r_str.empty() && (r_str.back() == ' ' || r_str.back() == '\t')) r_str.remove_suffix(1);

            std::vector<std::string> parts;
            size_t s = 0;
            while (s < r_str.length()) {
                size_t c = r_str.find(',', s);
                if (c == std::string_view::npos) c = r_str.length();
                std::string_view part = r_str.substr(s, c - s);
                while (!part.empty() && (part.front() == ' ' || part.front() == '\t')) part.remove_prefix(1);
                while (!part.empty() && (part.back() == ' ' || part.back() == '\t')) part.remove_suffix(1);
                if (!part.empty()) parts.emplace_back(part);
                s = c + 1;
            }

            if (parts.size() >= 2) {
                std::string type = parts[0];
                std::string target = (parts.size() >= 3) ? parts[2] : parts[1];
                std::string val = parts[1];

                Rule r{};
                if (iequals(target, "DIRECT")) safe_strncpy(r.outbound, "direct");
                else if (iequals(target, "REJECT") || iequals(target, "BLOCK")) safe_strncpy(r.outbound, "block");
                else safe_strncpy(r.outbound, "proxy");

                if (type == "DOMAIN") {
                    r.domains.push_back("full:" + val);
                    rules.push_back(r);
                } else if (type == "DOMAIN-SUFFIX") {
                    r.domains.push_back("domain:" + val);
                    rules.push_back(r);
                } else if (type == "DOMAIN-KEYWORD") {
                    r.domains.push_back(val);
                    rules.push_back(r);
                } else if (type == "IP-CIDR" || type == "IP-CIDR6") {
                    r.ips.push_back(val);
                    rules.push_back(r);
                } else if (type == "GEOIP") {
                    r.ips.push_back("geoip:" + val);
                    rules.push_back(r);
                } else if (type == "DST-PORT") {
                    r.port = val;
                    rules.push_back(r);
                }
            }
        } else if (!line.empty() && isalpha(static_cast<unsigned char>(line[0]))) {
            break;
        }
        search_pos = nl + 1;
    }
    return rules;
}

static bool is_xray_balancer_config(std::string_view obj) {
    if (obj.contains("\"balancers\"")) return true;
    if (obj.contains("\"balancerTag\"")) return true;
    return false;
}

std::vector<Balancer> parse_clash_balancers(std::string_view yaml) {
    std::vector<Balancer> balancers;
    size_t pg_pos = yaml.find("proxy-groups:");
    if (pg_pos == std::string_view::npos) return balancers;

    pg_pos += 13;
    size_t search_pos = pg_pos;
    size_t next_section = yaml.length();
    while ((search_pos = yaml.find('\n', search_pos)) != std::string_view::npos) {
        search_pos++;
        if (search_pos < yaml.length() && isalpha(static_cast<unsigned char>(yaml[search_pos]))) {
            next_section = search_pos;
            break;
        }
    }
    std::string_view block = yaml.substr(pg_pos, next_section - pg_pos);

    size_t start = 0;
    while (true) {
        size_t name_pos = block.find("- name:", start);
        if (name_pos == std::string_view::npos) break;

        size_t node_start = name_pos;
        while (node_start > 0 && (block[node_start - 1] == ' ' || block[node_start - 1] == '\t')) {
            node_start--;
        }

        size_t next_name_pos = block.find("- name:", name_pos + 7);
        size_t next_node_start = block.length();
        if (next_name_pos != std::string_view::npos) {
            next_node_start = next_name_pos;
            while (next_node_start > node_start && (block[next_node_start - 1] == ' ' || block[next_node_start - 1] == '\t')) {
                next_node_start--;
            }
        }

        std::string_view grp_str = block.substr(node_start, next_node_start - node_start);
        std::string name = yaml_get_val(grp_str, "name");
        std::string type = yaml_get_val(grp_str, "type");
        if (type.empty()) type = "select";

        if (!name.empty() && !iequals(name, "Proxy") && !iequals(name, "Auto")) {
            Balancer b{};
            safe_strncpy(b.name, name.c_str());
            safe_strncpy(b.type, type.c_str());

            size_t p_list = grp_str.find("proxies:");
            if (p_list != std::string_view::npos) {
                p_list += 8;
                size_t p_cur = p_list;
                while (p_cur < grp_str.length()) {
                    size_t dash = grp_str.find("- ", p_cur);
                    if (dash == std::string_view::npos) break;
                    size_t end_l = grp_str.find('\n', dash);
                    if (end_l == std::string_view::npos) end_l = grp_str.length();
                    std::string_view p_name = grp_str.substr(dash + 2, end_l - (dash + 2));
                    while (!p_name.empty() && (p_name.front() == ' ' || p_name.front() == '\t')) p_name.remove_prefix(1);
                    while (!p_name.empty() && (p_name.back() == ' ' || p_name.back() == '\t' || p_name.back() == '\r')) p_name.remove_suffix(1);
                    if (p_name.length() >= 2 && ((p_name.front() == '"' && p_name.back() == '"') || (p_name.front() == '\'' && p_name.back() == '\''))) {
                        p_name = p_name.substr(1, p_name.length() - 2);
                    }
                    if (!p_name.empty()) {
                        b.proxies.emplace_back(p_name);
                    }
                    p_cur = end_l + 1;
                }
            }
            if (!b.proxies.empty()) {
                balancers.push_back(b);
            }
        }

        if (next_name_pos == std::string_view::npos) break;
        start = next_name_pos;
    }
    return balancers;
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

    size_t start = 0;
    while (start < decoded.length()) {
        size_t nl = decoded.find('\n', start);
        if (nl == std::string_view::npos) nl = decoded.length();
        std::string_view line = decoded.substr(start, nl - start);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);

        if (!line.empty()) {
            Proxy p = parse_uri(line);
            if (p.protocol[0]) proxies.push_back(p);
        }
        start = nl + 1;
    }
    return proxies;
}

std::vector<Rule> parse_xray_rules(std::string_view json) {
    if (json.contains("rules:") && !json.contains("\"routing\"") && !json.contains("\"rules\"")) {
        return parse_clash_rules(json);
    }

    std::vector<Rule> rules;
    // routing.balancers may precede routing.rules; locate the rules key before
    // looking for its array rather than taking the first array in routing.
    const size_t routing_pos = json.find("\"routing\"");
    size_t r_pos = json.find("\"rules\"", routing_pos == std::string_view::npos ? 0 : routing_pos);
    if (r_pos == std::string_view::npos) return rules;

    size_t array_start = json.find('[', r_pos);
    if (array_start == std::string_view::npos) return rules;

    int depth = 0;
    size_t array_end = array_start;
    for (size_t i = array_start; i < json.length(); i++) {
        if (json[i] == '[') depth++;
        else if (json[i] == ']') {
            depth--;
            if (depth == 0) { array_end = i; break; }
        }
    }

    std::string_view rules_block = json.substr(array_start + 1, array_end - array_start - 1);
    
    size_t start = 0;
    while ((start = rules_block.find('{', start)) != std::string_view::npos) {
        int obj_depth = 0;
        size_t end = start;
        for (size_t i = start; i < rules_block.length(); i++) {
            if (rules_block[i] == '{') obj_depth++;
            else if (rules_block[i] == '}') {
                obj_depth--;
                if (obj_depth == 0) { end = i; break; }
            }
        }
        if (obj_depth == 0 && end > start) {
            std::string_view rule_obj = rules_block.substr(start, end - start + 1);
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
                rules.push_back(r);
            }
            start = end + 1;
        } else {
            break;
        }
    }
    return rules;
}

