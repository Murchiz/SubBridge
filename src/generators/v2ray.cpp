#include "common.h"
#include "endpoint.h"

static std::string gen_share_links(const std::vector<Proxy>& proxies) {
    std::string out;
    for (const auto& p : proxies) {
        if (!p.protocol[0]) continue;
        std::string_view proto = p.protocol;
        if (proto == "vless" || proto == "trojan") {
            std::string uri = std::format("{}://{}@{}?", proto, std::string_view(p.uuid), uri_endpoint(p));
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
            std::string uri = std::format("ss://{}@{}#{}\n", base64_encode(userinfo), uri_endpoint(p), url_encode(p.name));
            out += uri;
        }
        else if (proto == "vmess") {
            std::string json = std::format(
                R"({{"v":"2","ps":{},"add":{},"port":"{}","id":{},"aid":{},"scy":{},"net":{},"type":"none","host":{},"path":{},"tls":{},"sni":{},"alpn":{})",
                json_quote(p.name), json_quote(p.server), p.port, json_quote(p.uuid),
                json_quote(p.alterId[0] ? p.alterId : "0"), json_quote(p.cipher[0] ? p.cipher : "auto"),
                json_quote(p.type[0] ? p.type : "tcp"), json_quote(p.host), json_quote(p.path),
                json_quote(p.security), json_quote(p.sni), json_quote(p.alpn));
            if (p.fp[0]) json += std::format(",\"fp\":\"{}\"", sanitize_json(p.fp));
            if (std::string_view(p.security) == "tls" && p.allow_insecure.has_value()) {
                json += std::format(",\"insecure\":\"{}\"", *p.allow_insecure ? 1 : 0);
            }
            json += "}";
            out += std::format("vmess://{}\n", base64_encode(json));
        }
        else if (is_hysteria(proto)) {
            const bool hy2 = is_hysteria2(proto);
            std::string uri = std::format("{}://{}@{}?", hy2 ? "hysteria2" : "hysteria", std::string_view(p.uuid), uri_endpoint(p));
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
