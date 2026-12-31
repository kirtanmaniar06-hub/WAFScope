"""WAFScope | Smoke tests | Verify the active paranoia level and match requests to audit records."""

import argparse
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import time
import uuid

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


def checkpoint(path):
    stat = path.stat()
    return stat.st_size, (stat.st_dev, stat.st_ino)


def lookup(path, marker, offset, identity=None):
    found = []
    try:
        stream = path.open("rb")
    except FileNotFoundError as error:
        raise ValueError("audit log truncated or rotated") from error
    with stream:
        stat = os.fstat(stream.fileno())
        if offset > stat.st_size or (
            identity is not None and identity != (stat.st_dev, stat.st_ino)
        ):
            raise ValueError("audit log truncated or rotated")
        # This offset was sampled before sending the marked request. If it
        # splits an earlier record, only that record's suffix can be ignored.
        if offset:
            stream.seek(offset - 1)
            if stream.read(1) != b"\n":
                stream.readline()
        for line in stream:
            if not line.endswith(b"\n"):
                break
            try:
                tx = json.loads(line)["transaction"]
                headers = tx["request"]["headers"]
                if not isinstance(headers, dict):
                    raise TypeError("invalid headers")
            except (KeyError, TypeError) as error:
                raise ValueError("invalid audit record structure") from error
            if any(k.lower() == "x-lab-id" and v == marker for k, v in headers.items()):
                found.append(tx)
    if len(found) > 1:
        raise ValueError("duplicate audit marker")
    return found[0] if found else None


def classify(status, upstream, tx):
    try:
        if (
            not tx
            or status != tx["response"]["http_code"]
            or not isinstance(tx["messages"], list)
        ):
            return "invalid", []
        rules = sorted({str(m["details"]["ruleId"]) for m in tx["messages"]})
    except (KeyError, TypeError):
        return "invalid", []
    if "949110" in rules and (upstream or status != 403):
        return "invalid", rules
    if upstream:
        return {200: "allowed", 403: "shop-denied"}.get(status, "invalid"), rules
    if status == 403 and "949110" in rules:
        return "blocked", rules
    return "invalid", rules


def verify_level(tx, level):
    if not any(
        m["details"]["ruleId"] == "10002" and m["message"] == f"Active PL {level}"
        for m in tx["messages"]
    ):
        raise ValueError("Active paranoia level differs from requested level")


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
