"""WAFScope | Smoke tests | Verify the active paranoia level and match requests to audit records."""

import argparse
from http.client import HTTPConnection, HTTPException
import json
from pathlib import Path
import time
import uuid

from wafscope.audit import checkpoint, lookup, verify_level
from wafscope.classifier import classify

CASES = [
    ("GET", "/ready", "allowed"),
    ("GET", "/catalog", "allowed"),
    ("GET", "/search?q=blue", "allowed"),
    ("GET", "/product/4", "allowed"),
    ("GET", "/cart", "allowed"),
    ("GET", "/checkout", "allowed"),
    ("GET", "/orders", "allowed"),
    ("GET", "/members", "shop-denied"),
    ("LABCHECK", "/cart", "blocked"),
    ("LABCHECK", "/checkout", "blocked"),
]


def check(method, path, audit, level):
    marker = uuid.uuid4().hex
    offset, identity = checkpoint(audit)
    conn = HTTPConnection("127.0.0.1", 18080, timeout=3)
    try:
        conn.request(
            method,
            path,
            headers={
                "Host": "shop.local",
                "X-Lab-ID": marker,
                "User-Agent": "WAFScope/0.1",
                "Accept": "text/plain",
            },
        )
        response = conn.getresponse()
        response.read()
    finally:
        conn.close()
    deadline = time.monotonic() + 3
    while True:
        tx = lookup(audit, marker, offset, identity)
        if tx or time.monotonic() >= deadline:
            break
        time.sleep(0.05)
    if not tx or tx["request"]["uri"] != path or tx["request"]["method"] != method:
        raise ValueError(f"Missing or inconsistent audit evidence for {marker}")
    if path == "/ready":
        verify_level(tx, level)
        print(json.dumps(tx["producer"]))
    outcome, ids = classify(
        response.status, response.getheader("X-Shop") == "reached", tx
    )
    print(
        json.dumps(
            dict(
                marker=marker,
                method=method,
                path=path,
                status=response.status,
                outcome=outcome,
                rules=ids,
                level=level,
            )
        ),
        flush=True,
    )
    return outcome, ids


def run(level, audit):
    for method, path, expected in CASES:
        deadline = time.monotonic() + 25
        while True:
            try:
                outcome, ids = check(method, path, audit, level)
                break
            except (OSError, HTTPException):
                if path != "/ready" or time.monotonic() >= deadline:
                    raise
                time.sleep(0.4)
        if outcome != expected or (expected == "blocked" and "911100" not in ids):
            raise ValueError(
                f"{method} {path}: expected {expected}, got {outcome} with {ids}"
            )
    print(f"PASS PL{level}: {len(CASES)} linked transactions")
    # An actual CRS decision complements the /ready configuration probe.
    observed, ids = check("GET", "/search?q=caf%C3%A9", audit, level)
    expected = "blocked" if level >= 3 else "allowed"
    if observed != expected or (level >= 3 and "920272" not in ids):
        raise ValueError(f"Unexpected café decision at PL{level}: {observed} {ids}")
    print(f"PASS PL{level}: café {observed}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--level", type=int, choices=range(1, 5), required=True)
    parser.add_argument("--audit", type=Path, default=Path("/evidence/audit.json"))
    options = parser.parse_args()
    run(options.level, options.audit)
