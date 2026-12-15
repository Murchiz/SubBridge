#include "parser.h"
#include "generator.h"
#include "utils.h"
#include <fstream>
#include <sstream>
#include <cassert>
#include <cstring>
#include <filesystem>
#include <string_view>

namespace fs = std::filesystem;

void test_base64() {
    std::string encoded = "SGVsbG8gV29ybGQ="; // "Hello World"
    std::string decoded = base64_decode(encoded);
    assert(decoded == "Hello World");
    std::string binary;
    for (unsigned value = 0; value < 256; ++value) binary.push_back(static_cast<char>(value));
    assert(base64_decode(base64_encode(binary)) == binary);
    assert(base64_encode("f") == "Zg==");
    assert(base64_encode("fo") == "Zm8=");
    assert(base64_encode("foo") == "Zm9v");
    assert(base64_encode("foob") == "Zm9vYg==");
    assert(base64_encode("").empty());
    assert(base64_decode("").empty());
    std::println("test_base64 passed.");
}

void test_escaping() {
    std::string out = "url:";
    append_url_encoded(out, "azAZ09-_.~ /+&\xC3\xA9");
    assert(out == "url:azAZ09-_.~%20%2F%2B%26%C3%A9");
    out = "json:";
    append_json_escaped(out, std::string_view("a\0\"\\\r\n\t\x1f!", 9));
    assert(out == R"(json:a\u0000\"\\\r\n\t\u001f!)");
}

void test_parse_uri() {
    std::string uri = "vmess://eyJhZGQiOiIxMjcuMC4wLjEiLCJwb3J0IjoiMTA4MCIsImlkIjoiOTRhYzRjZGEtMTIzNC01Njc4LTlhYmMtZGVmMDExMjIzMzQ0In0=";
    Proxy p = parse_uri(uri);
    assert(std::string_view(p.protocol) == "vmess");
    assert(std::string_view(p.server) == "127.0.0.1");
    assert(p.port == 1080);
    assert(std::string_view(p.uuid) == "94ac4cda-1234-5678-9abc-def011223344");
    
    // Test Hysteria 1 URI
    std::string hy_uri = "hysteria://mytoken@12.34.56.78:12345?peer=my-sni.com&upmbps=50&downmbps=100&alpn=h3&obfs=obfs-type#HysteriaNode";
    Proxy p_hy = parse_uri(hy_uri);
    assert(std::string_view(p_hy.protocol) == "hysteria");
    assert(std::string_view(p_hy.server) == "12.34.56.78");
    assert(p_hy.port == 12345);
    assert(std::string_view(p_hy.uuid) == "mytoken");
    assert(std::string_view(p_hy.sni) == "my-sni.com");
    assert(std::string_view(p_hy.up) == "50");
    assert(std::string_view(p_hy.down) == "100");
    assert(std::string_view(p_hy.alpn) == "h3");
    assert(std::string_view(p_hy.obfs) == "obfs-type");
    assert(std::string_view(p_hy.name) == "HysteriaNode");

    // Test generator output for Hysteria 1
    std::vector<Proxy> list = { p_hy };
    std::string base64_v2ray = gen_v2ray(list);
    std::string raw_v2ray = base64_decode(base64_v2ray);
    assert(raw_v2ray.contains("hysteria://mytoken@12.34.56.78:12345?peer=my-sni.com&obfs=obfs-type&upmbps=50&downmbps=100&alpn=h3#HysteriaNode"));

    std::println("test_parse_uri passed.");
}

static const char* g_argv0 = nullptr;

static std::string find_test_file(const std::string& rel_path) {
    std::vector<fs::path> candidates;
    if (g_argv0) {
        fs::path exe_dir = fs::path(g_argv0).parent_path();
        candidates.push_back(exe_dir / rel_path);
        candidates.push_back(exe_dir / "tests" / rel_path);
        candidates.push_back(exe_dir / "../tests" / rel_path);
        candidates.push_back(exe_dir / "../../tests" / rel_path);
    }
    candidates.push_back(fs::path(rel_path));
    candidates.push_back(fs::path("tests") / rel_path);
    candidates.push_back(fs::path("..") / rel_path);
    candidates.push_back(fs::path("../tests") / rel_path);
    candidates.push_back(fs::path("../../tests") / rel_path);

    for (const auto& c : candidates) {
        if (fs::exists(c)) {
            return c.string();
        }
    }
    return "";
}

void test_parse_json() {
    // 1. Test example.json
    std::string example_path = find_test_file("example.json");
    assert(!example_path.empty() && "example.json fixture not found");
    {
        std::ifstream file(example_path);
        assert(file.is_open());
        std::stringstream buffer;
        buffer << file.rdbuf();
        std::vector<Proxy> proxies = parse_proxies(buffer.str());
        assert(proxies.size() == 1);
        const auto& p = proxies[0];
        assert(std::string_view(p.protocol) == "hysteria2");
        assert(std::string_view(p.server) == "example.com");
        assert(p.port == 47006);
        assert(std::string_view(p.uuid) == "example-uuid-0000-0000-0000-00000000");
        assert(std::string_view(p.sni) == "example.net");
        assert(std::string_view(p.alpn) == "h3");
    }

    // 2. Test fetched_sub.json
    std::string sub_path = find_test_file("fetched_sub.json");
    assert(!sub_path.empty() && "fetched_sub.json fixture not found");
    {
        std::ifstream file(sub_path);
        assert(file.is_open());
        std::stringstream buffer;
        buffer << file.rdbuf();
        std::vector<Proxy> proxies = parse_proxies(buffer.str());
        assert(proxies.size() == 4);
        int hysteria_cnt = 0;
        int vless_cnt = 0;
        int vmess_cnt = 0;
        for (const auto& p : proxies) {
            std::string_view proto = p.protocol;
            if (proto == "hysteria2" || proto == "hysteria") {
                hysteria_cnt++;
            } else if (proto == "vless") {
                vless_cnt++;
            } else if (proto == "vmess") {
                vmess_cnt++;
            }
        }
        assert(hysteria_cnt == 2);
        assert(vless_cnt == 1);
        assert(vmess_cnt == 1);
    }
    
    std::println("test_parse_json passed.");
}

void test_rules() {
    std::string filename = find_test_file("references/original.json");
    assert(!filename.empty() && "references/original.json fixture not found");

    std::ifstream file(filename);
    assert(file.is_open());
    std::stringstream buffer;
    buffer << file.rdbuf();
    std::string content = buffer.str();
    
    std::vector<Proxy> proxies = parse_proxies(content);
    std::vector<Rule> rules = parse_xray_rules(content);
    
    std::println("Parsed {} rules from original.json:", rules.size());
    for (size_t i = 0; i < rules.size(); i++) {
        std::println(" Rule #{}: outbound={}, domains={}, ips={}, protocols={}, port={}",
                     i, std::string_view(rules[i].outbound), rules[i].domains.size(),
                     rules[i].ips.size(), rules[i].protocols.size(), rules[i].port);
    }
    
    std::string clash = gen_clash(proxies, rules);
    std::string singbox = gen_singbox(proxies, "android", rules);
    
    std::println("Clash rule generation contains DOMAIN-SUFFIX: {}", 
                 clash.contains("DOMAIN-SUFFIX,img.avito.st,DIRECT") ? "YES" : "NO");
    std::println("Clash rule generation contains 255.255.255.255/32: {}", 
                 clash.contains("IP-CIDR,255.255.255.255/32,DIRECT,no-resolve") ? "YES" : "NO");
    std::println("Singbox rule generation contains domain_suffix: {}", 
                 singbox.contains("img.avito.st") ? "YES" : "NO");
    std::println("Singbox rule has no 'type: field': {}", 
                 !singbox.contains("\"type\":\"field\"") ? "YES" : "NO");
    
    assert(clash.contains("IP-CIDR,255.255.255.255/32,DIRECT,no-resolve"));
    assert(!singbox.contains("\"type\":\"field\""));
    std::println("test_rules passed.");
}

void test_clash_to_singbox_and_xray() {
    std::string_view clash_yaml = 
        "mixed-port: 7890\n"
        "proxies:\n"
        "  - name: \"Germany Reality\"\n"
        "    type: vless\n"
        "    server: example.org\n"
        "    port: 47005\n"
        "    uuid: example-uuid-0000-0000-0000-00000000\n"
        "    udp: true\n"
        "    flow: xtls-rprx-vision\n"
        "    tls: true\n"
        "    servername: example.com\n"
        "    client-fingerprint: firefox\n"
        "    reality-opts:\n"
        "      public-key: example-public-key\n"
        "      short-id: 16ee3a5f0387c553\n"
        "  - name: \"US HTTPS Proxy\"\n"
        "    type: https\n"
        "    server: 1.1.1.1\n"
        "    port: 8443\n"
        "    password: mysecret\n"
        "    sni: myproxy.com\n"
        "  - name: \"SS Node\"\n"
        "    type: ss\n"
        "    server: 2.2.2.2\n"
        "    port: 8388\n"
        "    cipher: aes-256-gcm\n"
        "    password: sspass\n"
        "rules:\n"
        "  - DOMAIN-SUFFIX,img.avito.st,REJECT\n"
        "  - IP-CIDR,255.255.255.255/32,DIRECT,no-resolve\n"
        "  - MATCH,Proxy\n";

    std::vector<Proxy> proxies = parse_proxies(clash_yaml);
    assert(proxies.size() == 3);
    assert(std::string_view(proxies[0].protocol) == "vless");
    assert(std::string_view(proxies[0].security) == "reality");
    assert(std::string_view(proxies[0].server) == "example.org");
    assert(proxies[0].port == 47005);
    assert(std::string_view(proxies[0].pbk) == "example-public-key");


    assert(std::string_view(proxies[1].protocol) == "https");
    assert(proxies[1].port == 8443);

    assert(std::string_view(proxies[2].protocol) == "shadowsocks");
    assert(std::string_view(proxies[2].cipher) == "aes-256-gcm");

    std::vector<Rule> rules = parse_xray_rules(clash_yaml);
    assert(rules.size() >= 2);

    std::string sb = gen_singbox(proxies, "android", rules);
    assert(!sb.contains("\"type\": \"https\""));
    assert(sb.contains("\"type\": \"http\""));
    assert(sb.contains("\"type\": \"shadowsocks\""));
    assert(sb.contains("\"method\": \"aes-256-gcm\""));
    assert(sb.contains("\"public_key\": \"example-public-key\""));

    std::string xray = gen_xray(proxies, "My Profile", rules);
    assert(xray.contains("\"routing\""));
    assert(xray.contains("\"inbounds\""));
    assert(xray.contains("\"outbounds\""));
    assert(xray.contains("\"protocol\": \"vless\""));
    assert(xray.contains("\"security\": \"reality\""));
    assert(xray.contains("\"remarks\": \"My Profile\""));

    std::println("test_clash_to_singbox_and_xray passed.");
}

void test_xray_grpc_roundtrip() {
    std::string_view grpc_json = 
        "{\n"
        "  \"remarks\": \"Sample-GRPC\",\n"
        "  \"outbounds\": [\n"
        "    {\n"
        "      \"protocol\": \"vless\",\n"
        "      \"settings\": {\n"
        "        \"vnext\": [{\n"
        "          \"address\": \"example.com\",\n"
        "          \"port\": 8443,\n"
        "          \"users\": [{ \"id\": \"00000000-0000-0000-0000-000000000000\", \"encryption\": \"none\" }]\n"
        "        }]\n"
        "      },\n"
        "      \"streamSettings\": {\n"
        "        \"network\": \"grpc\",\n"
        "        \"security\": \"reality\",\n"
        "        \"grpcSettings\": { \"serviceName\": \"grpc-service-test\" },\n"
        "        \"realitySettings\": {\n"
        "          \"serverName\": \"grpc.example.com\",\n"
        "          \"publicKey\": \"dummy-public-key\",\n"
        "          \"shortId\": \"0123456789abcdef\"\n"
        "        }\n"
        "      }\n"
        "    }\n"
        "  ]\n"
        "}\n";

    std::vector<Proxy> proxies = parse_proxies(grpc_json);
    assert(proxies.size() == 1);
    assert(std::string_view(proxies[0].protocol) == "vless");
    assert(std::string_view(proxies[0].type) == "grpc");
    assert(std::string_view(proxies[0].path) == "grpc-service-test");
    assert(std::string_view(proxies[0].sni) == "grpc.example.com");
    assert(std::string_view(proxies[0].pbk) == "dummy-public-key");
    assert(std::string_view(proxies[0].sid) == "0123456789abcdef");

    std::vector<Rule> rules = parse_xray_rules(grpc_json);
    std::string clash_yaml = gen_clash(proxies, rules);
    assert(clash_yaml.contains("grpc-service-name: grpc-service-test"));

    std::vector<Proxy> re_proxies = parse_proxies(clash_yaml);
    assert(re_proxies.size() == 1);
    assert(std::string_view(re_proxies[0].path) == "grpc-service-test");
    assert(std::string_view(re_proxies[0].type) == "grpc");

    std::string re_xray = gen_xray(re_proxies, "GRPC Test Profile", rules);
    assert(re_xray.contains("\"serviceName\": \"grpc-service-test\""));

    std::string re_sb = gen_singbox(re_proxies, "android", rules);
    assert(re_sb.contains("\"service_name\": \"grpc-service-test\""));

    std::println("test_xray_grpc_roundtrip passed.");
}

void test_multi_xray_json_subscription() {
    std::string_view multi_json = 
        "[\n"
        "  {\n"
        "    \"remarks\": \"Server-US\",\n"
        "    \"outbounds\": [\n"
        "      {\n"
        "        \"protocol\": \"vless\",\n"
        "        \"settings\": { \"address\": \"1.1.1.1\", \"port\": 443, \"id\": \"uuid-1\" },\n"
        "        \"streamSettings\": { \"network\": \"ws\", \"security\": \"tls\", \"serverName\": \"us.example.com\" }\n"
        "      },\n"
        "      { \"protocol\": \"freedom\", \"tag\": \"direct\" }\n"
        "    ]\n"
        "  },\n"
        "  {\n"
        "    \"remarks\": \"Server-DE\",\n"
        "    \"outbounds\": [\n"
        "      {\n"
        "        \"protocol\": \"trojan\",\n"
        "        \"settings\": { \"address\": \"2.2.2.2\", \"port\": 8443, \"password\": \"trojan-pass\" },\n"
        "        \"streamSettings\": { \"network\": \"grpc\", \"security\": \"reality\", \"grpcSettings\": { \"serviceName\": \"de-grpc\" }, \"realitySettings\": { \"publicKey\": \"pbk-de\", \"shortId\": \"sid-de\", \"serverName\": \"de.example.com\" } }\n"
        "      }\n"
        "    ]\n"
        "  }\n"
        "]\n";

    std::vector<Proxy> proxies = parse_proxies(multi_json);
    assert(proxies.size() == 2);
    assert(std::string_view(proxies[0].name) == "Server-US");
    assert(std::string_view(proxies[0].protocol) == "vless");
    assert(std::string_view(proxies[0].server) == "1.1.1.1");
    assert(proxies[0].port == 443);

    assert(std::string_view(proxies[1].name) == "Server-DE");
    assert(std::string_view(proxies[1].protocol) == "trojan");
    assert(std::string_view(proxies[1].server) == "2.2.2.2");
    assert(std::string_view(proxies[1].path) == "de-grpc");

    std::string xray_links = gen_v2ray(proxies);
    assert(!xray_links.empty());
    std::string decoded_links = base64_decode(xray_links);
    assert(decoded_links.contains("vless://"));
    assert(decoded_links.contains("trojan://"));
    assert(decoded_links.contains("serviceName=de-grpc"));

    std::println("test_multi_xray_json_subscription passed.");
}

void test_balancers_and_xray_jsons() {
    std::string_view synthetic_sub = 
        "[\n"
        "  {\n"
        "    \"remarks\": \"Auto Europe\",\n"
        "    \"routing\": {\n"
        "      \"balancers\": [{\n"
        "        \"tag\": \"balancer-eu\",\n"
        "        \"selector\": [\"proxy-2\", \"proxy-3\"],\n"
        "        \"strategy\": { \"type\": \"leastPing\" }\n"
        "      }],\n"
        "      \"rules\": [\n"
        "        { \"type\": \"field\", \"protocol\": [\"bittorrent\"], \"outboundTag\": \"block\" },\n"
        "        { \"type\": \"field\", \"domain\": [\"geosite:category-ru\"], \"outboundTag\": \"direct\" },\n"
        "        { \"type\": \"field\", \"ip\": [\"geoip:ru\"], \"outboundTag\": \"direct\" },\n"
        "        { \"type\": \"field\", \"balancerTag\": \"balancer-eu\", \"network\": \"tcp,udp\" }\n"
        "      ]\n"
        "    },\n"
        "    \"burstObservatory\": {\n"
        "      \"subjectSelector\": [\"proxy-\"],\n"
        "      \"interval\": \"1m\"\n"
        "    },\n"
        "    \"outbounds\": [\n"
        "      {\n"
        "        \"tag\": \"proxy-2\",\n"
        "        \"protocol\": \"vless\",\n"
        "        \"settings\": { \"vnext\": [{ \"address\": \"192.0.2.1\", \"port\": 443, \"users\": [{ \"id\": \"00000000-0000-0000-0000-000000000001\" }] }] },\n"
        "        \"streamSettings\": { \"network\": \"tcp\", \"security\": \"reality\", \"realitySettings\": { \"serverName\": \"example.com\", \"publicKey\": \"example-key-1\" } }\n"
        "      },\n"
        "      {\n"
        "        \"tag\": \"proxy-3\",\n"
        "        \"protocol\": \"vless\",\n"
        "        \"settings\": { \"vnext\": [{ \"address\": \"192.0.2.2\", \"port\": 443, \"users\": [{ \"id\": \"00000000-0000-0000-0000-000000000002\" }] }] },\n"
        "        \"streamSettings\": { \"network\": \"tcp\", \"security\": \"reality\", \"realitySettings\": { \"serverName\": \"example.com\", \"publicKey\": \"example-key-2\" } }\n"
        "      }\n"
        "    ]\n"
        "  },\n"
        "  {\n"
        "    \"remarks\": \"Server Germany\",\n"
        "    \"outbounds\": [\n"
        "      {\n"
        "        \"tag\": \"proxy\",\n"
        "        \"protocol\": \"vless\",\n"
        "        \"settings\": { \"vnext\": [{ \"address\": \"192.0.2.1\", \"port\": 443, \"users\": [{ \"id\": \"00000000-0000-0000-0000-000000000001\" }] }] },\n"
        "        \"streamSettings\": { \"network\": \"tcp\", \"security\": \"reality\", \"realitySettings\": { \"serverName\": \"example.com\", \"publicKey\": \"example-key-1\" } }\n"
        "      }\n"
        "    ]\n"
        "  },\n"
        "  {\n"
        "    \"remarks\": \"Server Netherlands\",\n"
        "    \"outbounds\": [\n"
        "      {\n"
        "        \"tag\": \"proxy\",\n"
        "        \"protocol\": \"vless\",\n"
        "        \"settings\": { \"vnext\": [{ \"address\": \"192.0.2.2\", \"port\": 443, \"users\": [{ \"id\": \"00000000-0000-0000-0000-000000000002\" }] }] },\n"
        "        \"streamSettings\": { \"network\": \"tcp\", \"security\": \"reality\", \"realitySettings\": { \"serverName\": \"example.com\", \"publicKey\": \"example-key-2\" } }\n"
        "      }\n"
        "    ]\n"
        "  }\n"
        "]\n";

    std::vector<Proxy> proxies;
    std::vector<Balancer> balancers;
    std::vector<Rule> rules;
    parse_subscription(synthetic_sub, proxies, balancers, rules);

    assert(!balancers.empty());
    assert(balancers.size() == 1);
    assert(std::string_view(balancers[0].name) == "Auto Europe");
    assert(balancers[0].proxies.size() == 2);
    assert(balancers[0].proxies[0] == "Server Germany");
    assert(balancers[0].proxies[1] == "Server Netherlands");
    assert(proxies.size() == 2);
    // rules must not be confused with the preceding balancers array.
    assert(rules.size() == 3);
    assert(rules[0].protocols == std::vector<std::string>{"bittorrent"});
    assert(rules[1].domains == std::vector<std::string>{"geosite:category-ru"});
    assert(rules[2].ips == std::vector<std::string>{"geoip:ru"});

    for (const auto& p : proxies) {
        std::string_view name = p.name;
        assert(name != "proxy-2");
        assert(name != "proxy-3");
    }

    std::string clash_yaml = gen_clash(proxies, rules, balancers, 0);
    assert(!clash_yaml.contains("- name: proxy-2"));
    assert(!clash_yaml.contains("- name: proxy-3"));
    assert(clash_yaml.contains("Auto Europe"));
    assert(!clash_yaml.contains("- name: Auto\n    type: url-test"));

    std::string clash_yaml_forced = gen_clash(proxies, rules, balancers, 1);
    assert(clash_yaml_forced.contains("- name: Auto\n    type: url-test"));

    std::string sb_json = gen_singbox(proxies, "android", rules, balancers, 0);
    assert(!sb_json.contains("\"tag\": \"proxy-2\""));
    assert(!sb_json.contains("\"tag\": \"proxy-3\""));
    assert(!sb_json.contains("xhttp"));
    assert(!sb_json.contains("\"tag\": \"Auto\""));
    assert(!sb_json.contains("geoip:ru/128"));
    assert(sb_json.contains("\"rule_set\":"));
    assert(sb_json.contains("\"http_clients\": [{\"tag\":\"default\"}]"));
    assert(sb_json.contains("\"default_http_client\":\"default\""));
    assert(!sb_json.contains("download_detour"));

    std::string sb_json_forced = gen_singbox(proxies, "android", rules, balancers, 1);
    assert(sb_json_forced.contains("\"tag\": \"Auto\""));

    std::string xray_jsons = gen_xray_jsons(proxies, balancers, rules);
    assert(xray_jsons.starts_with("[\n"));
    assert(xray_jsons.ends_with("]\n"));
    assert(xray_jsons.contains("\"balancers\":"));
    assert(xray_jsons.contains("\"burstObservatory\":"));
    assert(xray_jsons.contains("Auto Europe"));

    std::println("test_balancers_and_xray_jsons passed.");
}

int main(int argc, char* argv[]) {
    g_argv0 = (argc > 0) ? argv[0] : nullptr;
    std::println("Running tests...");
    test_base64();
    test_escaping();
    test_parse_uri();
    test_parse_json();
    test_rules();
    test_clash_to_singbox_and_xray();
    test_xray_grpc_roundtrip();
    test_multi_xray_json_subscription();
    test_balancers_and_xray_jsons();
    std::println("All tests passed successfully.");
    return 0;
}





