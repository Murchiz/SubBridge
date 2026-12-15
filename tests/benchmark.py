# /// script
# requires-python = ">=3.9"
# dependencies = ["psutil>=5.9"]
# ///
"""Measure conversion stages and sample only the server process, not the driver."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from statistics import median
import subprocess
import tempfile
import time

import psutil
from loopback import server


def measure(proc, seconds, request=None, workers=1):
    def cpu():
        times = proc.cpu_times()
        return times.user + times.system

    def load():
        count = 0
        while time.monotonic() < deadline:
            status, body = request()
            if status != 200 or not body:
                raise RuntimeError(f"Conversion failed: HTTP {status}")
            count += 1
        return count

    with ThreadPoolExecutor(workers) as clients:
        start = prev = time.monotonic()
        deadline = start + seconds
        initial = last = cpu()
        tasks = [clients.submit(load) for _ in range(workers)] if request else []
        samples = []
        rss = 0
        while prev < deadline or any(not task.done() for task in tasks):
            time.sleep(0.1)
            now = time.monotonic()
            current = cpu()
            samples.append(100 * (current - last) / (now - prev))
            rss = max(rss, proc.memory_info().rss)
            prev, last = now, current
        count = sum(task.result() for task in tasks)
    elapsed = prev - start
    used = last - initial
    average = 100 * used / elapsed
    peak = max(samples)
    cores = psutil.cpu_count()
    machine = f"   machine avg/peak {average/cores:.2f}%/{peak/cores:.2f}%" if cores else ""
    per_request = f"   {1000 * used / count:.3f} CPU ms/request" if count else ""
    print(f"  {count:5} requests / {elapsed:.2f}s   CPU avg {average:.2f}%"
          f"   peak {peak:.2f}%{machine}{per_request}   sampled RSS max {rss/2**20:.1f} MiB",
          flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("executable", type=Path)
    parser.add_argument("--target", choices=["v2ray", "clash", "singbox-pc", "xray-one"], default="v2ray")
    parser.add_argument("--seconds", type=int, default=5)
    parser.add_argument("--runs", type=int, default=5)
    args = parser.parse_args()
    if min(args.runs, args.seconds) < 1:
        parser.error("seconds and runs must be positive")
    exe = args.executable.resolve()
    print(f"{args.target}, {psutil.cpu_count()} logical CPUs, 100% = one core, ~100 ms samples")
    with tempfile.TemporaryDirectory() as folder:
        source = Path(folder) / "nodes.txt"
        for count in (100, 1000, 10000):
            source.write_bytes("".join(
                f"vless://00000000-0000-4000-8000-{i:012}@node{i}.example.org:443"
                f"?type=ws&security=tls&path=%2Fws#Node{i}\n" for i in range(count)
            ).encode())
            timings = []
            for _ in range(args.runs):
                result = subprocess.check_output([exe, source, args.target], text=True)
                nodes, size, parse, generate, peak = map(float, result.split())
                if nodes != count or not size:
                    raise RuntimeError(result)
                timings.append((parse, generate, peak))
            parse, generate, peak = zip(*timings)
            print(f"{count} nodes: median parse {median(parse):.3f} ms,"
                  f" generate {median(generate):.3f} ms, peak RSS {max(peak)/1024:.1f} MiB", flush=True)
            with server(exe, source, target=args.target) as (child, request):
                proc = psutil.Process(child.pid)
                if count == 100:
                    print("Idle:", flush=True)
                    measure(proc, args.seconds)
                # The HTTP route must generate the same format as the native run.
                status, body = request(args.target)
                if status != 200 or len(body) != size:
                    raise RuntimeError(f"{args.target}: HTTP {status}, {len(body)} bytes, expected {size:.0f}")
                del body
                for workers in (1, 4):
                    print(f"{workers} client(s):", flush=True)
                    measure(proc, args.seconds, lambda: request(args.target), workers)


if __name__ == "__main__":
    main()
