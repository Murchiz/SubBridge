#include "common.h"
#include "endpoint.h"

static void append_parameter(std::string& out, std::string_view key, std::string_view value) {
    out += key;
    out += '=';
    append_url_encoded(out, value);
    out += '&';
}

static std::string gen_share_links(const std::vector<Proxy>& proxies) {
    std::string out;
    out.reserve(proxies.size() * 144);
    for (const auto& p : proxies) {
        if (!p.protocol[0]) continue;
        std::string_view proto = p.protocol;
        if (proto == "vless" || proto == "trojan" || is_hysteria(proto)) {
            out += is_hysteria2(proto) ? "hysteria2" : proto;
            out += "://";
            out += p.uuid;
            out += '@';
            append_uri_endpoint(out, p);
            out += '?';
        }
        if (proto == "vless" || proto == "trojan") {
            if (proto == "vless") {
                append_parameter(out, "encryption", cipher_or(p, "none"));
            }

            std::string_view net = p.type[0] ? p.type : "tcp";
            if (net == "httpupgrade") net = "ws";
            append_parameter(out, "type", net);
            if (p.security[0]) append_parameter(out, "security", p.security);
            if (p.flow[0]) append_parameter(out, "flow", p.flow);
            if (p.sni[0]) append_parameter(out, "sni", p.sni);
            if (p.fp[0]) append_parameter(out, "fp", p.fp);
            if (!p.pbk.empty()) append_parameter(out, "pbk", p.pbk);
            if (p.sid[0]) append_parameter(out, "sid", p.sid);
            if (p.host[0]) append_parameter(out, "host", p.host);

            if (net == "grpc") {
                append_parameter(out, "serviceName", p.path);
                append_parameter(out, "mode", p.mode[0] ? p.mode : "gun");
            } else {
                if (p.path[0]) append_parameter(out, "path", p.path);
                // XHTTP extra settings depend on the selected mode (for example,
                // uplinkDataPlacement=header requires packet-up). Do not drop it.
                if (net == "xhttp" && p.mode[0]) {
                    append_parameter(out, "mode", p.mode);
                }
            }

            if (p.alpn[0]) append_parameter(out, "alpn", p.alpn);
            if (!p.extra.empty()) append_parameter(out, "extra", p.extra);
            if (!p.finalmask.empty()) append_parameter(out, "fm", p.finalmask);
            if (std::string_view(p.security) == "tls" && p.allow_insecure.has_value()) {
                append_parameter(out, "allowInsecure", *p.allow_insecure ? "1" : "0");
            }
            out.pop_back();
        }
        else if (proto == "shadowsocks" || proto == "ss") {
            std::string userinfo = std::format("{}:{}", cipher_or(p, "aes-128-gcm"), std::string_view(p.uuid));
            out += "ss://";
            out += base64_encode(userinfo);
            out += '@';
            append_uri_endpoint(out, p);
        }
        else if (proto == "vmess") {
            std::string json = std::format(
                R"({{"v":"2","ps":{},"add":{},"port":"{}","id":{},"aid":{},"scy":{},"net":{},"type":"none","host":{},"path":{},"tls":{},"sni":{},"alpn":{})",
                json_quote(p.name), json_quote(p.server), p.port, json_quote(p.uuid),
                json_quote(p.alterId[0] ? p.alterId : "0"), json_quote(cipher_or(p, "auto")),
                json_quote(p.type[0] ? p.type : "tcp"), json_quote(p.host), json_quote(p.path),
                json_quote(p.security), json_quote(p.sni), json_quote(p.alpn));
            if (p.fp[0]) json += std::format(",\"fp\":\"{}\"", sanitize_json(p.fp));
            if (std::string_view(p.security) == "tls" && p.allow_insecure.has_value()) {
                json += std::format(",\"insecure\":\"{}\"", *p.allow_insecure ? 1 : 0);
            }
            json += "}";
            out += "vmess://";
            out += base64_encode(json);
            out += '\n';
            continue;
        }
        else if (is_hysteria(proto)) {
            const bool hy2 = is_hysteria2(proto);
            if (p.sni[0]) append_parameter(out, hy2 ? "sni" : "peer", p.sni);
            if (p.obfs[0]) append_parameter(out, "obfs", p.obfs);
            if (!p.obfs_pass.empty()) append_parameter(out, hy2 ? "obfs-password" : "obfsParam", p.obfs_pass);
            if (!hy2 && p.up[0]) append_parameter(out, "upmbps", p.up);
            if (!hy2 && p.down[0]) append_parameter(out, "downmbps", p.down);
            if (p.alpn[0]) append_parameter(out, "alpn", p.alpn);
            if (p.fp[0]) append_parameter(out, "fp", p.fp);
            if (p.allow_insecure.has_value()) append_parameter(out, "insecure", *p.allow_insecure ? "1" : "0");
            if (hy2 && !p.finalmask.empty()) append_parameter(out, "fm", p.finalmask);
            out.pop_back();
        } else continue;
        out += '#';
        append_url_encoded(out, p.name);
        out += '\n';
    }
    return out;
}

std::string gen_v2ray(const std::vector<Proxy>& proxies) {
    return base64_encode(gen_share_links(proxies));
}
