"""Offline CLI and real loopback HTTP regression checks."""
import base64
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit

from benchmark_cases import compare, fixture
from loopback import server


def main(executable, bench):
    with tempfile.TemporaryDirectory() as folder:
        source = Path(folder) / "nodes.txt"
        output = Path(folder) / "result"

        # CI compares 17 pairs. A single outlier must not trigger an alert.
        base = [1.0] * 17
        assert not compare(base, [1.1] * 16 + [20])[2]
        assert not compare(base, [1.2] * 15 + [1, 1])[2]
        assert compare(base, [1.2] * 16 + [1])[2]
        assert len(fixture(10000, "mixed")) <= 2**21
        source.write_bytes(fixture(7, "mixed"))
        subprocess.run([executable, "--convert", "xray-one", source, output], check=True)
        nodes = json.loads(output.read_bytes())["outbounds"][:7]
        assert [node["protocol"] for node in nodes] == [
            "vless", "vmess", "trojan", "shadowsocks", "hysteria", "vless", "vless"]
        assert nodes[5]["streamSettings"]["security"] == "reality"
        assert nodes[6]["streamSettings"]["xhttpSettings"]["extra"]["noSSEHeader"] is True

        def convert(success=True, destination=output):
            result = subprocess.run([executable, "--convert", "v2ray", source, destination],
                                    capture_output=True)
            assert result.returncode == (0 if success else 1), result
            if success:
                return base64.b64decode(output.read_bytes(), validate=True).decode().splitlines()
            assert b"Successfully converted" not in result.stdout
            return result.stderr

        vm = dict(ps='Office "East"\\\n', add="example.org", port=443, aid=5,
                  scy="aes-128-gcm", path='/a"b', id="test", net="ws")
        source.write_bytes(b"vmess://" + base64.b64encode(json.dumps(vm).encode()))
        link, = convert()
        decoded = json.loads(base64.b64decode(link.split("://")[1], validate=True))
        for key, value in vm.items():
            assert decoded[key] == str(value), decoded
        subprocess.run([executable, "--convert", "singbox-pc", source, output], check=True)
        outbounds = json.loads(output.read_bytes())["outbounds"]
        proxy = next(item for item in outbounds if item["type"] == "vmess")
        assert proxy["security"] == vm["scy"] and proxy["alter_id"] == vm["aid"]
        assert proxy["transport"]["path"] == vm["path"]

        # Both optional values exceed the former 4096-byte buffers.
        encryption = "test." + "a" * 5000
        extra = {"headers": {"X-Test": "b" * 5000}}
        query = urlencode(dict(type="xhttp", encryption=encryption, extra=json.dumps(extra)))
        source.write_text(f"vless://demo@example.org:443?{query}&customFlag=true#Large")
        link, = convert()
        params = parse_qs(urlsplit(link).query)
        assert params["encryption"] == [encryption]
        assert json.loads(params["extra"][0]) == {**extra, "custom-flag": True}

        for scheme, key in (("vless", "pbk"), ("hysteria2", "obfs-password")):
            value = "a+&/=" * 40
            source.write_text(f"{scheme}://demo@example.org:443?{urlencode({key: value})}#Long")
            link, = convert()
            assert parse_qs(urlsplit(link).query)[key] == [value]

        # Nested settings and punctuation in quoted rule values must not
        # change which members or array boundaries the JSON reader selects.
        domains = [r"regexp:^node[0-9]{2}\.example$", 'regexp:^say"hi"$']
        source.write_text(json.dumps({
            "outbounds": [{"protocol": "trojan", "settings": {
                "other": {"address": "ignored.example", "port": 123},
                "servers": [{"address": "test.example", "port": 443, "password": "test"}]
            }}],
            "routing": {"rules": [{"outboundTag": "direct", "domain": domains, "port": 443}]}
        }))
        link, = convert()
        assert "@test.example:443" in link
        subprocess.run([executable, "--convert", "xray-one", source, output], check=True)
        rule, = json.loads(output.read_bytes())["routing"]["rules"]
        assert rule["domain"] == domains and rule["port"] == "443"

        endpoint = "[2001:db8::1]:443"
        for scheme in ("vless", "trojan", "hysteria", "hysteria2", "ss"):
            source.write_text(f"{scheme}://aes-128-gcm:demo@{endpoint}#Node")
            link, = convert()
            assert "@" + endpoint in link, link
        for port in ("0", "65536", "-1", "443xyz", "999999999999", ""):
            source.write_text("trojan://demo@example.org:" + port)
            convert(False)

        source.write_bytes(b"")
        convert(False)
        node = b"trojan://demo@example.org:443#First\n"
        source.write_bytes(node.ljust(2 * 1024 * 1024, b" "))
        assert len(convert()) == 1
        convert(False, Path(folder))
        if Path("/dev/full").exists():
            convert(False, "/dev/full")
        original = output.read_bytes()
        source.write_bytes(source.read_bytes() + b"\n" + node)
        assert b"2 MiB" in convert(False)
        assert output.read_bytes() == original

        with server(bench, source) as (_, request):
            assert request()[0] == 502
            source.write_bytes(b"")
            assert request()[0] == 422
            source.write_bytes(node)
            with ThreadPoolExecutor(8) as clients:
                responses = list(clients.map(lambda _: request(), range(32)))
            assert all(status == 200 and b"First" in base64.b64decode(body)
                       for status, body in responses)

        with server(bench, source, ttl=2) as (_, request):
            assert request("raw") == (200, node)
            source.write_bytes(node.replace(b"First", b"Second"))
            assert b"First" in base64.b64decode(request()[1])
            assert b"proxies:" in request("Clash")[1]
            time.sleep(2.1)
            assert b"Second" in base64.b64decode(request()[1])

        class Provider(BaseHTTPRequestHandler):
            fetches = 0

            def do_GET(self):
                type(self).fetches += 1
                data = source.read_bytes()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        with HTTPServer(("127.0.0.1", 0), Provider) as upstream:
            worker = threading.Thread(target=upstream.serve_forever)
            worker.start()
            try:
                url = f"http://127.0.0.1:{upstream.server_port}/nodes"
                with server(bench, url, ttl=60) as (_, request):
                    source.write_bytes(node.ljust(2 * 1024 * 1024 + 1, b" "))
                    assert request()[0] == 502
                    source.write_bytes(node)
                    with ThreadPoolExecutor(4) as clients:
                        responses = list(clients.map(request, ["raw"] * 4))
                    assert responses == [(200, node)] * 4
                    assert Provider.fetches == 2  # Failed fetch not cached; one shared retry.
            finally:
                upstream.shutdown()
                worker.join()


if __name__ == "__main__":
    main(*sys.argv[1:])
