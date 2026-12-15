#include "common.h"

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
        if (!parse_endpoint(hostport.substr(0, hostport.find('/')), p)) return {};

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
        std::string ps_decoded = get_json_str("ps");
        safe_strncpy(p.name, ps_decoded.c_str());
        std::string server_decoded = get_json_str("add");
        safe_strncpy(p.server, server_decoded.c_str());
        const auto port = json_extract_member(jstr, "port");
        p.port = parse_port(port.starts_with('"') ? port.substr(1, port.size()-2) : port);
        if (!p.port || !p.server[0]) return {};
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
        if (!parse_endpoint(host_port, p)) return {};
        safe_strncpy(p.cipher, user.substr(0, split).c_str());
        safe_strncpy(p.uuid, user.substr(split + 1).c_str());
    }
    return p;
}
