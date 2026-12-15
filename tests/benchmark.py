# /// script
# requires-python = ">=3.9"
# dependencies = ["psutil>=5.9"]
# ///
"""Measure conversion stages and sample only the server process, not the driver."""
import argparse
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from statistics import median
import subprocess
import tempfile
import time

import psutil
from benchmark_cases import compare, fixture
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
    parser.add_argument("--workload", choices=["vless", "mixed"], default="vless")
    parser.add_argument("--baseline", type=Path, help="Base revision's bridge_bench")
    parser.add_argument("--json", type=Path, help="Save per-run native measurements")
    parser.add_argument("--native-only", action="store_true", help="Skip HTTP load tests")
    args = parser.parse_args()
    if min(args.runs, args.seconds) < 1:
        parser.error("seconds and runs must be positive")
    exe = args.executable.resolve()
    builds = {"current": exe}
    if args.baseline:
        builds["base"] = args.baseline.resolve()
        if args.runs < 11:
            print("Fewer than 11 pairs: descriptive comparison only; use --runs 17 for alerts.")
    report = {"target": args.target, "workload": args.workload, "cases": {}}
    print(f"{args.target}, {args.workload}, {psutil.cpu_count()} logical CPUs, 100% = one core, ~100 ms samples")
    with tempfile.TemporaryDirectory() as folder:
        source = Path(folder) / "nodes.txt"
        for count in (100, 1000, 10000):
            source.write_bytes(fixture(count, args.workload))
            samples = {key: {"parse_ms": [], "generate_ms": [], "peak_kib": []} for key in builds}
            report["cases"][count] = samples
            for i in range(args.runs):
                # Alternate execution order to balance warm caches and clock drift.
                for key in (reversed(builds) if i % 2 else builds):
                    result = subprocess.check_output([builds[key], source, args.target], text=True)
                    nodes, size, parse, generate, peak = map(float, result.split())
                    if nodes != count or not size:
                        raise RuntimeError(result)
                    samples[key]["parse_ms"].append(parse)
                    samples[key]["generate_ms"].append(generate)
                    samples[key]["peak_kib"].append(peak)
                    samples[key]["output_bytes"] = int(size)
            for key, data in samples.items():
                print(f"{count} nodes ({key}): median parse {median(data['parse_ms']):.3f} ms,"
                      f" generate {median(data['generate_ms']):.3f} ms,"
                      f" peak RSS {max(data['peak_kib'])/1024:.1f} MiB", flush=True)
            if args.baseline:
                for stage in ("parse_ms", "generate_ms"):
                    delta, p, alert = compare(samples["base"][stage], samples["current"][stage])
                    message = f"{args.target}/{args.workload}/{count} {stage}: {delta:+.1f}% paired median, p={p:.3g}"
                    print(("REGRESSION: " if alert else "") + message)
                    if alert and os.getenv("GITHUB_ACTIONS"):
                        print("::warning::" + message, file=sys.stderr)
                if samples["base"]["output_bytes"] != samples["current"]["output_bytes"]:
                    print("Output size changed; check format differences before interpreting timings.")
            if args.native_only:
                continue
            size = samples["current"]["output_bytes"]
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
    if args.json:
        args.json.write_text(json.dumps(report, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
