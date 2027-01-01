"""WAFScope | Integration tests | Verify request paths, body sizes and firewall decisions."""

import argparse
from hashlib import sha256
from urllib.parse import urlencode
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection, HTTPException
import json
from pathlib import Path
import sys
import time
import uuid

from wafscope.audit import checkpoint, lookup, verify_level
from wafscope.classifier import classify

FORM = {"Content-Type": "application/x-www-form-urlencoded"}
JSON = {"Content-Type": "application/json"}


def send(audit, method, path, body=None, extra=None):
    marker = uuid.uuid4().hex
    offset, identity = checkpoint(audit)
    if isinstance(body, str):
        body = body.encode("utf-8")
    conn = HTTPConnection("127.0.0.1", 18080, timeout=5)
    headers = {
        "Host": "shop.local",
        "X-Lab-ID": marker,
        "User-Agent": "WAFScope/0.1",
        "Accept": "text/plain",
        **(extra or {}),
    }
    try:
        conn.request(method, path, body=body, headers=headers)
        res = conn.getresponse()
        res.read()
    finally:
        conn.close()
    deadline = time.monotonic() + 3
    tx = None
    while not tx and time.monotonic() < deadline:
        tx = lookup(audit, marker, offset, identity)
        if not tx:
            time.sleep(0.05)
    outcome, rules = classify(res.status, res.getheader("X-Shop") == "reached", tx)
    if not tx or not isinstance(tx.get("response", {}).get("headers"), dict):
        return "invalid", rules, res.status, tx
    if outcome != "invalid":
        # Compare the proxy's upstream status with independent shop and audit markers.
        recorded = {k.lower(): v for k, v in tx["response"]["headers"].items()}
        reached = outcome in ("allowed", "shop-denied")
        expected = sha256(path.encode("ascii")).hexdigest() if reached else None
        if (
            recorded.get("x-lab-upstream") != (str(res.status) if reached else None)
            or res.getheader("X-Lab-Upstream") != (str(res.status) if reached else None)
            or recorded.get("x-shop") != ("reached" if reached else None)
            or recorded.get("x-shop-target") != expected
            or res.getheader("X-Shop-Target") != expected
        ):
            outcome = "invalid"
    request = tx.get("request", {}) if tx else {}
    if request.get("method") != method or request.get("uri") != path:
        outcome = "invalid"
    if method == "POST" and res.status == 200:
        if res.getheader("X-Shop-Bytes") != str(len(body or b"")):
            outcome = "invalid"
    return outcome, rules, res.status, tx


def wait_ready(audit, level):
    for _ in range(50):
        try:
            outcome, _, status, tx = send(audit, "GET", "/ready")
        except (OSError, HTTPException):
            pass
        else:
            if outcome == "allowed" and status == 200 and tx:
                verify_level(tx, level)
                return
        time.sleep(0.4)
    raise TimeoutError("No verified WAF and shop readiness response")


def post_results(audit, body, head):
    results = Counter()
    for _ in range(30):
        try:
            outcome, rules, status, _ = send(audit, "POST", "/checkout", body, head)
            key = status if outcome == "allowed" else (outcome, status, tuple(rules))
        except (OSError, HTTPException) as error:
            key = type(error).__name__
        results[key] += 1
    return results


def path_matches(path, seen, outcome):
    return seen == path and outcome in ("allowed", "blocked")


def concurrent_count(audit):
    def one(i):
        try:
            outcome, _, _, tx = send(audit, "GET", f"/product/{i}")
        except (OSError, HTTPException):
            return False
        return outcome == "allowed" and tx["request"]["uri"] == f"/product/{i}"

    with ThreadPoolExecutor(10) as pool:
        return sum(pool.map(one, range(100)))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--level", type=int, choices=range(1, 5), required=True)
    p.add_argument("--audit", type=Path, default=Path("/evidence/audit.json"))
    a = p.parse_args()
    wait_ready(a.audit, a.level)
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
    check("T2 path fidelity", path_matches(path, seen, o), f"logged={seen} {o} {s}")

    # 3. Concurrent requests keep their own evidence
    good = concurrent_count(a.audit)
    check("T3 correlation x100", good == 100, f"{good}/100")

    # 4. Benign POST bodies are inspected and reach the shop
    for name, body, head in [
        ("form", "item=4&qty=1", FORM),
        ("json", json.dumps({"item": 4, "note": "leave at door"}), JSON),
        ("large", "note=" + "a" * 100_000, FORM),
    ]:
        results = post_results(a.audit, body, head)
        check(f"T4 POST {name} x30", results == {200: 30}, dict(results))

    if a.level == 1:
        for size in (200 * 1024, 1024 * 1024):
            body = "note=" + "a" * (size - 5)
            outcome, _, status, _ = send(a.audit, "POST", "/checkout", body, FORM)
            check(
                f"T4 body boundary {size}", outcome == "allowed", f"{status} {outcome}"
            )

    # 5. Methods a real shop needs (default CRS policy refuses them)
    for method in ("PUT", "DELETE"):
        o, r, s, _ = send(a.audit, method, "/profile")
        check(
            f"T5 {method} refused by policy",
            o == "blocked" and "911100" in r,
            f"{o} {s} {r}",
        )

    # 6. Inert code samples exercise detector families without executing code.
    for family, samples in (
        ("942", ("SELECT 1 UNION SELECT 2", "SELECT 3 UNION ALL SELECT 4")),
        (
            "941",
            (
                '<script type="application/json">{}</script>',
                '<script type="text/plain">sample</script>',
            ),
        ),
    ):
        for index, sample in enumerate(samples, 1):
            path = "/search?" + urlencode({"q": sample})
            o, r, s, _ = send(a.audit, "GET", path)
            check(
                f"T6 {family} sample {index}",
                o == "blocked"
                and "949110" in r
                and any(rule.startswith(family) for rule in r),
                f"{o} {s} {r}",
            )

    strict = "blocked" if a.level >= 3 else "allowed"
    for path, expected in (
        ("/catalog?q=red%20hat&q=blue", strict),
        ("/caf%C3%A9", strict),
        ("/catalog//item", "allowed"),
        ("/catalog%2Fitem", "allowed"),
        ("/members?next=1", "shop-denied"),
    ):
        o, r, s, _ = send(a.audit, "GET", path)
        check(f"T7 {path}", o == expected, f"{o} {s} {r}")

    print(f"PL{a.level}: {len(failed)} failed {failed}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
