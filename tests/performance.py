"""WAFScope | Optional benchmark | Time a fixed PL1 catalog workload on loopback."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection, HTTPException
import json
import os
import sys
from pathlib import Path
from time import perf_counter

from tests.integration.test_firewall import wait_ready


def catalog(_):
    start = perf_counter()
    with closing(HTTPConnection("127.0.0.1", 18080, timeout=5)) as conn:
        conn.request(
            "GET",
            "/catalog",
            headers={
                "Host": "shop.local",
                "User-Agent": "WAFScope/0.1",
                "Accept": "text/plain",
            },
        )
        with conn.getresponse() as response:
            if (
                response.read() != b"Local shop"
                or response.status != 200
                or response.getheader("X-Shop") != "reached"
            ):
                raise RuntimeError("Catalog did not reach the shop")
    return (perf_counter() - start) * 1000


def snapshot(pids):
    ticks = pages = 0
    for pid in pids:
        fields = (
            (Path("/proc") / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()
        )
        ticks += int(fields[11]) + int(fields[12])
        pages += int(fields[21])
    return ticks / os.sysconf("SC_CLK_TCK"), pages * os.sysconf("SC_PAGE_SIZE") / 2**20


def resources(pids):
    if pids:
        try:
            return snapshot(pids)
        except (OSError, ValueError, IndexError, AttributeError):
            return None
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit", type=Path, default=Path("/evidence/audit.json"))
    parser.add_argument(
        "--pids", type=int, nargs="+", help="Linux service PIDs visible to the runner"
    )
    args = parser.parse_args()
    try:
        wait_ready(args.audit, 1)
    except (OSError, HTTPException, ValueError):
        print("The PL1 lab is unavailable", file=sys.stderr)
        return 2
    for workers in (1, 4):
        with ThreadPoolExecutor(workers) as pool:
            try:
                list(pool.map(catalog, range(10)))
                before = resources(args.pids)
                start = perf_counter()
                samples = sorted(pool.map(catalog, range(100)))
                duration = perf_counter() - start
            except (OSError, HTTPException, RuntimeError):
                print("Incomplete catalog benchmark. Check the lab.", file=sys.stderr)
                return 2
            report = dict(
                workers=workers,
                completed=len(samples),
                p50_ms=round(samples[49], 3),
                p95_ms=round(samples[94], 3),
                requests_per_second=round(100 / duration, 1),
            )
            after = resources(args.pids)
            if before and after:
                report.update(
                    cpu_seconds=round(after[0] - before[0], 3),
                    rss_before_mib=round(before[1], 2),
                    rss_after_mib=round(after[1], 2),
                )
            elif args.pids:
                report["resources"] = "unavailable"
            print(json.dumps(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
