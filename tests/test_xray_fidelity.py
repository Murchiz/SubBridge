"""Offline CLI fidelity checks, not an end-to-end client import test."""
import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import parse_qs, urlencode, urlsplit


def main():
    executable = str(Path(sys.argv[1]).resolve())
    fixtures = Path(__file__).resolve().parent / "reference"
    source = json.loads((fixtures / "leastload_balancer.json").read_text(encoding="utf-8"))

    with tempfile.TemporaryDirectory() as temporary:
        output = Path(temporary) / "output.txt"

        def convert(target, fixture):
            subprocess.run(
                [executable, "--convert", target, str(fixtures / fixture), str(output)],
                check=True,
                capture_output=True,
            )
            return output.read_text(encoding="utf-8")

        output.write_text("keep-existing-output")
        for target in ("unsupported-target", ""):
            failed = subprocess.run(
                [executable, "--convert", target, str(Path(temporary) / "missing-source"), str(output)],
                capture_output=True, text=True,
            )
            assert failed.returncode == 1
            assert "Unsupported conversion target" in failed.stderr
            assert output.read_text() == "keep-existing-output"

        configs = json.loads(convert("xray-jsons", "leastload_balancer.json"))
        assert configs[0] == source, "Upstream balancer changed during conversion"
        assert len(configs) == 5  # Balancer plus the four expanded member nodes.

        links = base64.b64decode(convert("xray", "leastload_balancer.json"), validate=True).decode().splitlines()
        assert len(links) == 4
        for link in links:
            query = parse_qs(urlsplit(link).query)
            assert query["security"] == ["reality"]
            assert query["type"] == ["tcp"]
            assert query["flow"] == ["xtls-rprx-vision"]

        hysteria = json.loads((fixtures / "hysteria2_xray.json").read_text())
        native_hysteria = hysteria["outbounds"][0]
        for target in ("xray-jsons", "xray-one", "xray-json", "v2ray-json"):
            result = json.loads(convert(target, "hysteria2_xray.json"))
            if isinstance(result, list):
                assert len(result) == 1
                result = result[0]
            assert result["outbounds"][0] == native_hysteria, "Hysteria 2 outbound was changed"

        uri_file = Path(temporary) / "hysteria.txt"
        for scheme in ("hysteria2", "hy2"):
            uri_file.write_text(
                f"{scheme}://dummy-auth@192.0.2.91:443?sni=example.com"
                "&obfs=salamander&obfs-password=dummy-mask#Synthetic\n"
            )
            result = json.loads(convert("xray-one", uri_file))["outbounds"][0]
            assert result["protocol"] == "hysteria"
            assert result["settings"] == {"address": "192.0.2.91", "port": 443, "version": 2}
            stream = result["streamSettings"]
            assert stream["network"] == "hysteria"
            assert stream["hysteriaSettings"] == {"version": 2, "auth": "dummy-auth"}
            assert stream["security"] == "tls"
            assert stream["tlsSettings"]["alpn"] == ["h3"]
            assert stream["finalmask"]["udp"] == [
                {"type": "salamander", "settings": {"password": "dummy-mask"}}
            ]

        # Unsupported Hysteria 1 must not silently turn into VLESS, crash, or
        # overwrite an existing output file with a broken configuration.
        uri_file.write_text("hysteria://dummy-auth@192.0.2.91:443#Synthetic\n")
        output.write_text("keep-existing-output")
        failed = subprocess.run(
            [executable, "--convert", "xray-jsons", str(uri_file), str(output)],
            capture_output=True, text=True,
        )
        assert failed.returncode == 1
        assert "Hysteria 1 is not supported" in failed.stderr
        assert output.read_text() == "keep-existing-output"
        assert base64.b64decode(convert("xray", uri_file)).decode().startswith("hysteria://")

        encoded = convert("xray", "grpc_reality_uri.txt")
        link = base64.b64decode(encoded, validate=True).decode("utf-8")
        query = parse_qs(urlsplit(link.strip()).query)
        assert query["type"] == ["grpc"]
        assert query["serviceName"] == ["synthetic-grpc"]
        assert query["mode"] == ["gun"]
        assert query["security"] == ["reality"]
        assert query["sni"] == ["example.net"]
        assert query["pbk"] == ["dummy-public-key"]

        def link_query(target, path):
            link = base64.b64decode(convert(target, path), validate=True).decode().strip()
            return parse_qs(urlsplit(link).query)

        def singbox_tls(path):
            outbounds = json.loads(convert("singbox-pc", path))["outbounds"]
            return next(outbound["tls"] for outbound in outbounds if outbound["type"] in ("hysteria", "hysteria2"))

        # Finalmask is a stream setting, independent of XHTTP mode and extra.
        mask = {"tcp": [{"type": "header-custom", "settings": {"data": 'dummy }] "&#+%'}}]}
        extra = {"uplinkDataPlacement": "header"}
        node = Path(temporary) / "node.txt"
        for transport in ("tcp", "ws", "grpc", "xhttp"):
            query = {"type": transport, "security": "tls", "fm": json.dumps(mask),
                     "allowInsecure": "true", "path": "/test"}
            if transport == "xhttp":
                query.update(mode="packet-up", extra=json.dumps(extra))
            node.write_text(f"vless://dummy-id@192.0.2.91:443?{urlencode(query)}#Synthetic\n")
            for target in ("xray", "v2ray"):
                shared = link_query(target, node)
                assert json.loads(shared["fm"][0]) == mask
                assert shared["allowInsecure"] == ["1"]
                if transport == "xhttp":
                    assert json.loads(shared["extra"][0]) == extra
                    assert shared["mode"] == ["packet-up"]
                else:
                    assert "extra" not in shared
            config = json.loads(convert("xray-one", node))
            stream = config["outbounds"][0]["streamSettings"]
            assert stream["network"] == transport
            assert stream["finalmask"] == mask
            assert stream["tlsSettings"]["allowInsecure"] is True
            node.write_text(json.dumps(config))
            shared = link_query("xray", node)
            assert json.loads(shared["fm"][0]) == mask
            assert shared["allowInsecure"] == ["1"]

        for invalid in ("[]", '{"udp":[}', '{}, "security": "none"'):
            node.write_text(f"vless://dummy@192.0.2.91:443?{urlencode({'fm': invalid})}#Synthetic\n")
            stream = json.loads(convert("xray-one", node))["outbounds"][0]["streamSettings"]
            assert "finalmask" not in stream
            assert "fm" not in link_query("xray", node)

        node.write_text("hy2://dummy@192.0.2.91:443?" + urlencode({
            "fm": json.dumps({"quicParams": {"congestion": "bbr"}}),
            "obfs": "salamander", "obfs-password": "dummy-mask",
        }))
        stream = json.loads(convert("xray-one", node))["outbounds"][0]["streamSettings"]
        assert stream["finalmask"] == {"quicParams": {"congestion": "bbr"}}

        for setting, expected in (("", None), ("&allow_insecure=0", False), ("&insecure=unknown", None)):
            node.write_text(f"trojan://dummy@192.0.2.91:443?security=tls{setting}#Synthetic\n")
            stream = json.loads(convert("xray-one", node))["outbounds"][0]["streamSettings"]
            assert stream["tlsSettings"].get("allowInsecure") is expected
            assert "finalmask" not in stream

        # A setting on a nested endpoint does not change the main TLS policy.
        node.write_text(
            "proxies:\n"
            "  - name: Synthetic\n    type: hysteria2\n    server: 192.0.2.91\n    port: 443\n"
            "    password: dummy\n    realm-opts:\n      skip-cert-verify: true\n"
        )
        assert "insecure" not in link_query("xray", node)
        node.write_text(
            "proxies:\n  - {name: Synthetic, type: hysteria2, server: 192.0.2.91, port: 443, "
            "password: dummy, realm-opts: {skip-cert-verify: true}, skip-cert-verify: false}\n"
        )
        assert link_query("xray", node)["insecure"] == ["0"]

        # The converter must not swap a pinned connection for an unverified one.
        node.write_text("hy2://dummy@192.0.2.91:443?insecure=1&pinSHA256=dummy-pin#Pinned\n")
        assert not singbox_tls(node).get("insecure")

        vmess = {"ps": "Synthetic", "add": "192.0.2.91", "port": "443", "id": "dummy",
                 "net": "ws", "tls": "tls", "alpn": "h2,http/1.1", "fp": "firefox", "insecure": "0"}
        node.write_text("vmess://" + base64.b64encode(json.dumps(vmess).encode()).decode())
        vmess_link = base64.b64decode(convert("xray", node), validate=True).decode().strip()
        rebuilt = json.loads(base64.b64decode(vmess_link.removeprefix("vmess://"), validate=True))
        for key in ("alpn", "fp", "insecure"):
            assert rebuilt[key] == vmess[key]

        for scheme in ("hysteria", "hysteria2", "hy2"):
            node.write_text(f"{scheme}://dummy@192.0.2.91:443?"
                            "sni=example.com&alpn=h3%2Ctest-alpn&fp=firefox&insecure=1#Synthetic\n")
            shared = link_query("xray", node)
            assert shared["alpn"] == ["h3,test-alpn"]
            assert shared["fp"] == ["firefox"]
            assert shared["insecure"] == ["1"]
            tls = singbox_tls(node)
            assert tls["alpn"] == ["h3", "test-alpn"]
            assert tls["insecure"] is True
            assert "utls" not in tls  # sing-box does not support uTLS for QUIC.
            yaml = convert("clash", node)
            assert "    skip-cert-verify: true\n" in yaml
            assert "    alpn:\n      - h3\n      - test-alpn\n" in yaml
            assert "    client-fingerprint: firefox\n" in yaml
            node.write_text(yaml, encoding="utf-8")
            from_yaml = link_query("xray", node)
            for key in ("alpn", "fp", "insecure"):
                assert from_yaml[key] == shared[key]
            if scheme != "hysteria":
                tls = json.loads(convert("xray-one", node))["outbounds"][0]["streamSettings"]["tlsSettings"]
                assert tls["alpn"] == ["h3", "test-alpn"]
                assert tls["fingerprint"] == "firefox"
                assert tls["allowInsecure"] is True

        encoded = convert("xray", "hysteria2_xray.json")
        shared = parse_qs(urlsplit(base64.b64decode(encoded, validate=True).decode().strip()).query)
        assert shared["alpn"] == ["h3"]
        assert shared["fp"] == ["firefox"]
        node.write_text(encoded)
        rebuilt = json.loads(convert("xray-one", node))["outbounds"][0]["streamSettings"]
        native_stream = native_hysteria["streamSettings"]
        for field in ("finalmask", "hysteriaSettings", "network"):
            assert rebuilt[field] == native_stream[field]

    print("Xray transport, TLS, balancer and Hysteria CLI fidelity checks passed.")


if __name__ == "__main__":
    main()
