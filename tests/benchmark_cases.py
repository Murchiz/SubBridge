"""Deterministic inputs and paired timing comparisons for bridge_bench."""
import base64
import json
from math import comb
from statistics import median


def link(i, workload):
    uid = f"00000000-0000-4000-8000-{i:012}"
    host = f"node{i}.example.org"
    name = f"Node{i}"
    vless = f"vless://{uid}@{host}:443"
    kind = i % 7 if workload == "mixed" else 0
    if kind == 1:
        vm = dict(v="2", ps=name, add=host, port=443, id=uid, aid=0,
                  scy="auto", net="ws", tls="tls", path="/vm", sni=host)
        return "vmess://" + base64.b64encode(json.dumps(vm).encode()).decode()
    if kind == 2:
        return f"trojan://demo{i}@{host}:443?security=tls&type=grpc&serviceName=rpc#{name}"
    if kind == 3:
        user = base64.urlsafe_b64encode(f"aes-256-gcm:demo{i}".encode()).decode().rstrip("=")
        return f"ss://{user}@{host}:8388#{name}"
    if kind == 4:
        return f"hysteria2://demo{i}@{host}:443?sni={host}&obfs=salamander&obfs-password=test#{name}"
    if kind == 5:
        return (f"{vless}?type=tcp&security=reality&sni={host}&fp=chrome"
                f"&pbk={'A' * 43}&sid=abcdef12&flow=xtls-rprx-vision#{name}")
    if kind == 6:
        return f"{vless}?type=xhttp&security=tls&path=%2Fstream&mode=auto&extra=%7B%22noSSEHeader%22%3Atrue%7D#{name}"
    return f"{vless}?type=ws&security=tls&path=%2Fws#{name}"


def fixture(count, workload):
    return "".join(link(i, workload) + "\n" for i in range(count)).encode()


def compare(base, current):
    """One-sided exact sign test against a 10% slowdown, counting ties against."""
    n = len(base)
    if not n or len(current) != n or min(base) <= 0:
        raise ValueError("Expected paired timings with a positive baseline")
    ratios = [new / old for old, new in zip(base, current)]
    slower = sum(r > 1.10 for r in ratios)
    probability = sum(comb(n, k) for k in range(slower, n + 1)) / 2**n
    # Two OSes x four formats x two workloads x three sizes x two stages.
    return 100 * (median(ratios) - 1), probability, probability < 0.05 / 96
