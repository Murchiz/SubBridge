"""Offline CLI checks of the decoded client payloads, using synthetic servers."""
import base64
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import quote, urlencode


def decode_links(text, scheme):
    results = []
    for line in text.splitlines():
        match = re.fullmatch(fr"{scheme}://([a-z0-9]+)/([A-Za-z0-9_-]+)", line)
        assert match, "Expected a plain-text link with unpadded Base64URL"
        kind, payload = match.groups()
        payload += "=" * (-len(payload) % 4)
        results.append((kind, json.loads(base64.urlsafe_b64decode(payload))))
    return results


def main(executable, temporary):
    source = temporary / "input.txt"
    output = temporary / "output.txt"

    def convert(target, scheme, *options):
        subprocess.run(
            [str(executable), "--convert", target, str(source), str(output), *options],
            check=True, capture_output=True,
        )
        return decode_links(output.read_text(encoding="utf-8"), scheme)

    name = 'Test "🚀"'
    path = '/say/"hello"'
    extra = {"uplinkDataPlacement": "header", "uplinkDataKey": "X-Data"}
    mask = {"tcp": [{"type": "fragment", "settings": {"length": "10-20"}}]}
    vless = "vless://00000000-0000-0000-0000-000000000001@192.0.2.10:443?"
    query = {
        "type": "xhttp", "security": "tls", "sni": "example.test", "allowInsecure": "0",
        "path": path, "mode": "packet-up", "extra": json.dumps(extra), "fm": json.dumps(mask),
    }
    grpc = {"type": "grpc", "host": "grpc.example.test", "serviceName": "service", "mode": "multi"}
    ss = base64.urlsafe_b64encode(b"aes-256-gcm:dummy-pass").decode().rstrip("=")
    vmess = base64.b64encode(json.dumps({
        "ps": "VMess", "add": "192.0.2.40", "port": "8443",
        "id": "00000000-0000-0000-0000-000000000002", "aid": "5", "scy": "aes-128-gcm",
    }).encode()).decode()
    plaintext = (
        f"{vless}{urlencode(query)}#{quote(name)}\n"
        f"{vless}{urlencode(grpc)}#gRPC\n"
        "hysteria2://dummy@192.0.2.20:443?obfs=salamander&obfs-password=mask&sni=example.test#Hysteria\n"
        f"ss://{ss}@192.0.2.30:8388#Shadowsocks\n"
        f"vmess://{vmess}\n"
    )
    source.write_text(base64.b64encode(plaintext.encode()).decode(), encoding="utf-8")
    profiles = convert("v2rayn", "v2rayn")
    assert [kind for kind, _ in profiles] == ["vless", "vless", "hysteria2", "shadowsocks", "vmess"]
    assert [p["ConfigType"] for _, p in profiles] == [5, 5, 7, 3, 1]
    assert all(p["ConfigVersion"] == 4 for _, p in profiles)
    first, second, hy2, shadowsocks, vmess = [profile for _, profile in profiles]
    assert first["Remarks"] == name and first["AllowInsecure"] == "false"
    assert first["Address"] == "192.0.2.10" and first["Port"] == 443
    assert first["ProtoExtraObj"]["VlessEncryption"] == "none"
    assert json.loads(first["Finalmask"]) == mask
    transport = first["TransportExtraObj"]
    assert transport["Path"] == path and transport["XhttpMode"] == "packet-up"
    assert json.loads(transport["XhttpExtra"]) == extra
    assert second["TransportExtraObj"] == {
        "GrpcAuthority": "grpc.example.test", "GrpcServiceName": "service", "GrpcMode": "multi",
    }
    assert hy2["ProtoExtraObj"]["SalamanderPass"] == "mask"
    assert shadowsocks["ProtoExtraObj"]["SsMethod"] == "aes-256-gcm"
    assert shadowsocks["Password"] == "dummy-pass"
    assert vmess["ProtoExtraObj"] == {"AlterId": "5", "VmessSecurity": "aes-128-gcm"}

    throne = convert("throne", "throne")
    assert [kind for kind, _ in throne] == ["add"] * 5
    xhttp, grpc, hy2, ss, vmess = [profile for _, profile in throne]
    assert xhttp["tag"] == name and xhttp["protocol"] == "vless"
    assert xhttp["settings"]["address"] == "192.0.2.10" and "vnext" not in xhttp["settings"]
    assert xhttp["streamSettings"]["xhttpSettings"] == {
        "path": path, "host": "example.test", "mode": "packet-up", "extra": extra,
    }
    assert xhttp["streamSettings"]["finalmask"] == mask
    assert xhttp["streamSettings"]["tlsSettings"]["allowInsecure"] is False
    assert grpc["streamSettings"]["grpcSettings"]["multiMode"] is True
    assert hy2["type"] == "hysteria2" and hy2["obfs"] == {"type": "salamander", "password": "mask"}
    assert ss["type"] == "shadowsocks" and ss["method"] == "aes-256-gcm" and ss["password"] == "dummy-pass"
    assert vmess["type"] == "vmess" and vmess["alter_id"] == 5 and vmess["security"] == "aes-128-gcm"
    throne_json = convert("throne_json", "throne")
    assert [json.loads(p["config"])["protocol"] for _, p in throne_json[-2:]] == ["shadowsocks", "vmess"]
    assert throne_json[-2][1]["subtype"] == "xrayoutbound"

    outbound = convert("v2rayn_outbound", "v2rayn")
    assert [kind for kind, _ in outbound] == ["outbound"] * 5
    assert all(p["ConfigType"] == 13 and p["CoreType"] == 2 for _, p in outbound)
    assert outbound[0][1]["CustomOutboundObj"]["streamSettings"]["xhttpSettings"]["extra"] == extra

    def node(tag, address):
        return {
            "tag": tag, "protocol": "vless",
            "settings": {"vnext": [{
                "address": address, "port": 443, "users": [{"id": "dummy", "encryption": "none"}],
            }]},
            "streamSettings": {"network": "tcp", "finalmask": mask},
        }

    # The standalone shares a tag with an unrelated group member. The member
    # must come from the group's own config, not be found by global tag.
    standalone = node("proxy", "192.0.2.31")
    members = [node("proxy-1", "192.0.2.32"), node("proxy-2", "192.0.2.33")]
    # Same server as the first group member, with different tag and key order.
    shared = {
        "streamSettings": {"finalmask": mask, "network": "tcp"},
        "settings": members[0]["settings"],
        "protocol": "vless",
        "tag": "proxy",
    }
    # Same endpoint as the first member, but different credentials: don't merge it.
    distinct = node("proxy", "192.0.2.32")
    distinct["settings"]["vnext"][0]["users"][0]["id"] = "different"
    group = {
        "remarks": "Upstream group",
        "outbounds": [*members, node("other", "192.0.2.34"), {"tag": "proxy-direct", "protocol": "freedom"}],
        "routing": {"balancers": [{"tag": "balancer", "selector": ["proxy"], "strategy": {"type": "leastLoad"}}]},
    }
    source.write_text(json.dumps([
        {"remarks": "Standalone", "outbounds": [standalone]},
        {"remarks": "Shared member", "outbounds": [shared]},
        {"remarks": "Distinct credentials", "outbounds": [distinct]},
        group,
    ]))
    mixed = convert("v2rayn_outbound", "v2rayn", "--force-balancer")
    assert [kind for kind, _ in mixed] == ["policygroup", "policygroup"] + ["outbound"] * 4
    policy, auto, server, a, alternate, b = [profile for _, profile in mixed]
    assert [p["CustomOutboundObj"] for p in (server, a, alternate, b)] == [standalone, shared, distinct, members[1]]
    assert a["Remarks"] == "Shared member"
    assert len({p["IndexId"] for _, p in mixed}) == len(mixed)
    assert policy["ConfigType"] == 101 and policy["Remarks"] == "Upstream group"
    assert policy["ProtoExtraObj"]["MultipleLoad"] == 4
    assert policy["ProtoExtraObj"]["ChildItems"].split(",") == [a["IndexId"], b["IndexId"]]
    assert auto["ProtoExtraObj"]["ChildItems"].split(",") == [p["IndexId"] for p in (server, a, alternate, b)]

    # A balancer-only source also creates member profiles through the parser's
    # standalone fallback. Reuse those IDs instead of emitting the members twice.
    source.write_text(json.dumps(group))
    only_group = convert("v2rayn_outbound", "v2rayn")
    assert [kind for kind, _ in only_group] == ["policygroup", "outbound", "outbound", "outbound"]
    assert only_group[0][1]["ProtoExtraObj"]["ChildItems"].split(",") == [
        p["IndexId"] for _, p in only_group[1:3]
    ]

    source.write_text("""proxies:
  - name: First
    type: ss
    server: 192.0.2.41
    port: 8388
    cipher: aes-128-gcm
    password: dummy-first
  - name: Second
    type: ss
    server: 192.0.2.42
    port: 8388
    cipher: aes-128-gcm
    password: dummy-second
proxy-groups:
  - name: Failover
    type: fallback
    proxies:
      - Second
      - First
  - name: Manual
    type: select
    proxies:
      - First
""")
    clash = convert("v2rayn_outbound", "v2rayn")
    assert [kind for kind, _ in clash] == ["policygroup", "outbound", "outbound"]
    failover, first, second = [profile for _, profile in clash]
    assert failover["Remarks"] == "Failover"
    assert failover["ProtoExtraObj"]["MultipleLoad"] == 1
    assert failover["ProtoExtraObj"]["ChildItems"].split(",") == [second["IndexId"], first["IndexId"]]

    fixture = Path(__file__).with_name("reference") / "hysteria2_xray.json"
    config = json.loads(fixture.read_text(encoding="utf-8"))
    finalmask = config["outbounds"][0]["streamSettings"]["finalmask"]
    finalmask["udp"] = [{
        "type": "salamander", "settings": {"password": "mask", "packetSize": "64-128"},
    }]
    source.write_text(json.dumps(config))
    [(kind, profile)] = convert("v2rayn", "v2rayn")
    assert kind == "hysteria2" and profile["ConfigType"] == 7 and profile["CoreType"] == 2
    assert profile["Address"] == "192.0.2.91" and profile["Password"] == "dummy-auth"
    assert json.loads(profile["Finalmask"]) == finalmask
    assert profile["ProtoExtraObj"] == {"SalamanderPass": "mask", "GeckoMinPacketSize": "64", "GeckoMaxPacketSize": "128"}
    [(kind, profile)] = convert("throne", "throne")
    assert kind == "add" and profile["type"] == "hysteria2"
    assert profile["obfs"] == {"type": "gecko", "password": "mask", "min_packet_size": 64, "max_packet_size": 128}
    assert profile["tls"] == {"enabled": True, "server_name": "example.com", "alpn": ["h3"]}
    [(kind, profile)] = convert("throne_json", "throne")
    assert kind == "add" and profile["subtype"] == "xrayoutbound"
    assert json.loads(profile["config"]) == config["outbounds"][0]

    ws = {"type": "ws", "security": "tls", "sni": "example.test", "host": "ws.example.test", "fp": "chrome"}
    source.write_text(f"{vless}{urlencode(ws)}#WebSocket\n")
    [(kind, profile)] = convert("throne", "throne")
    assert kind == "add" and profile["type"] == "vless" and profile["packet_encoding"] == "xudp"
    assert profile["transport"] == {"type": "ws", "headers": {"Host": "ws.example.test"}}
    assert profile["tls"]["utls"] == {"enabled": True, "fingerprint": "chrome"}

    standalone["mux"] = {"enabled": False}
    source.write_text(json.dumps(standalone))
    [(kind, profile)] = convert("throne", "throne")
    assert kind == "add" and profile["protocol"] == "vless"
    assert profile["settings"]["address"] == "192.0.2.31" and "vnext" not in profile["settings"]
    assert profile["streamSettings"] == standalone["streamSettings"]
    assert profile["mux"] == standalone["mux"]


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        main(Path(sys.argv[1]).resolve(), Path(directory))
