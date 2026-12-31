"""Extra Day 1 checks. Run next to smoke.py against the local lab only."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
import json
from pathlib import Path
import sys
import time
import uuid

sys.path.insert(0, "/opt/lab")
from smoke import classify, lookup

FORM = {"Content-Type": "application/x-www-form-urlencoded"}
JSON = {"Content-Type": "application/json"}


def send(audit, method, path, body=None, extra=None):
    marker, offset = uuid.uuid4().hex, audit.stat().st_size
    conn = HTTPConnection("127.0.0.1", 18080, timeout=5)
    headers = {"Host": "shop.local", "X-Lab-ID": marker,
               "User-Agent": "WAFScope/0.1", "Accept": "text/plain", **(extra or {})}
    try:
        conn.request(method, path, body=body, headers=headers)
        res = conn.getresponse()
        res.read()
    finally:
        conn.close()
    deadline = time.monotonic() + 3
    tx = None
    while not tx and time.monotonic() < deadline:
        tx = lookup(audit, marker, offset)
        if not tx:
            time.sleep(0.05)
    outcome, rules = classify(res.status, res.getheader("X-Shop") == "reached", tx)
    return outcome, rules, res.status, tx


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--level", type=int, required=True)
    p.add_argument("--audit", type=Path, default=Path("/evidence/audit.json"))
    a = p.parse_args()
    for _ in range(50):
        try:
            send(a.audit, "GET", "/ready")
            break
        except OSError:
            time.sleep(0.4)
    failed = []

    def check(name, ok, detail):
        print(("PASS " if ok else "FAIL ") + name, "|", detail)
        if not ok:
            failed.append(name)

    # 1. The level must change behaviour, not only a variable
    o, r, s, _ = send(a.audit, "GET", "/search?q=caf%C3%A9")
    want = "blocked" if a.level >= 3 else "allowed"
    check("T1 level canary", o == want, f"{o} {s} {r}")

    # 2. Request reaches the WAF unchanged
    path = "/a/../catalog"
    o, r, s, tx = send(a.audit, "GET", path)
    seen = tx and tx["request"]["uri"]
    check("T2 path fidelity", seen == path, f"logged={seen} {o} {s}")

    # 3. Concurrent requests keep their own evidence
    def one(i):
        o, r, s, tx = send(a.audit, "GET", f"/product/{i}")
        return o == "allowed" and tx["request"]["uri"] == f"/product/{i}"
    with ThreadPoolExecutor(10) as pool:
        good = sum(pool.map(one, range(100)))
    check("T3 correlation x100", good == 100, f"{good}/100")

    # 4. Benign POST bodies are inspected and reach the shop
    for name, body, head in [
        ("form", "item=4&qty=1", FORM),
        ("json", json.dumps({"item": 4, "note": "leave at door"}), JSON),
        ("large", "note=" + "a" * 100_000, FORM),
    ]:
        results = []
        for _ in range(30):
            try:
                results.append(send(a.audit, "POST", "/checkout", body, head)[2])
            except OSError as e:
                results.append(type(e).__name__)
        check(f"T4 POST {name} x30", set(results) == {200}, {x: results.count(x) for x in set(results)})

    # 5. Methods a real shop needs (default CRS policy refuses them)
    for method in ("PUT", "DELETE"):
        o, r, s, _ = send(a.audit, method, "/profile")
        check(f"T5 {method} refused by policy", o == "blocked" and "911100" in r, f"{o} {s} {r}")

    print(f"PL{a.level}: {len(failed)} failed {failed}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
