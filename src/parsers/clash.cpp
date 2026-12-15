#include "common.h"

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
    p.port = parse_port(port_str);
    if (!p.port) return {};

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
    if (proto == "vmess") safe_strncpy(p.alterId, yaml_get_val(node_str, "alterId").c_str());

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
