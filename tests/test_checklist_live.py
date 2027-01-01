"""Extra Day 2 checklist probes. Only use an isolated, disposable Compose project."""
import json
import os
import subprocess
import unittest
import uuid


def probe():
    from contextlib import closing
    from http.client import HTTPConnection
    from pathlib import Path
    from tests.integration.test_firewall import send, FORM, concurrent_count, wait_ready
    from wafscope.audit import checkpoint, lookup
    from wafscope.classifier import receipt
    import time

    log = Path("/evidence/audit.json")
    wait_ready(log, 1)
    results = {}
    policy = [Path("/etc/modsecurity/crs/crs-setup.conf"),
              *Path("/usr/share/modsecurity-crs/rules").glob("*901*.conf")]
    import sys
    for source in policy:
        for line in source.read_text().splitlines():
            if "allowed_methods=" in line.lower():
                print("METHOD POLICY", source.name, line.strip(), file=sys.stderr)

    def check(ids, ok, detail):
        for key in ids.split():
            results[key] = [bool(ok), detail]

    def request(ids, method, path, expected, body=None):
        try:
            outcome, rules, status, tx = send(log, method, path, body, FORM if body else {})
            valid = outcome == expected and tx["request"]["uri"] == path
            if expected == "blocked":
                valid = valid and "949110" in rules and "911100" in rules
            check(ids, valid, [outcome, status, rules])
        except Exception as exc:
            check(ids, False, str(exc))

    request("HTTP-001 DEC-001 RUN-001", "GET", "/catalog", "allowed")
    request("HTTP-002 DEC-002 RUN-005 WAF-020", "POST", "/checkout", "allowed", "q=café")
    for i, method in enumerate(("PUT", "DELETE", "PATCH", "OPTIONS", "LABCHECK"), 4):
        ids = f"HTTP-{i:03}"
        if i == 8:
            ids += " DEC-005 SEC-013 SEC-014 RUN-003"
        request(ids, method, "/cart", "allowed" if method == "OPTIONS" else "blocked")
    request("DEC-004 RUN-018", "GET", "/members?next=1", "shop-denied")
    for ids, path in [
        ("HTTP-009 RUN-006", "/catalog?a=2&a=1"),
        ("HTTP-010", "/caf%C3%A9"),
        ("HTTP-011", "/catalog%2Fitem"),
        ("HTTP-012", "/catalog//item"),
        ("HTTP-013 RUN-004", "/search?q=caf%C3%A9"),
        ("HTTP-015", "/catalog?"),
        ("HTTP-016", "/cart?a=1&b=2"),
        ("SEC-012", "/search?q=SQL+and+XSS+books"),
    ]:
        request(ids, "GET", path, "allowed")
    count = concurrent_count(log)
    check("DEC-015 AUD-014", count == 100, f"{count}/100 concurrent receipts")

    for key, method, path in [("HTTP-019", "gEt", "/catalog"), ("HTTP-020", "GET", "/catalog")]:
        try:
            with closing(HTTPConnection("127.0.0.1", 18080, timeout=5)) as conn:
                seen = []
                for i in range(2):
                    marker = uuid.uuid4().hex
                    pos = checkpoint(log)
                    url = path if key == "HTTP-019" else path + str(i)
                    conn.request(method, url, headers={"Host":"shop.local","X-Lab-ID":marker,
                                                        "Accept":"text/plain","User-Agent":"WAFScope"})
                    sock = conn.sock
                    res = conn.getresponse()
                    res.read()
                    if key == "HTTP-020" and i == 0:
                        first = sock
                    tx = None
                    for _ in range(50):
                        tx = lookup(log, marker, *pos)
                        if tx:
                            break
                        time.sleep(.01)
                    seen.append((res.status, receipt(res, tx, method, url, None)[0]))
                ok = seen == [(200, "allowed")]*2 and first is sock if key == "HTTP-020" else (
                    seen[0] == seen[1] and (seen[0][0] == 400 or seen[0][1] == "blocked"))
                check(key, ok, seen)
        except Exception as exc:
            check(key, False, str(exc))
    from wafscope.runner import bundled, ready, measure
    config = ready(1)
    blocked = []
    for case in bundled()[0].cases:
        if case.source == "policy-controls-v1" and case.split == "tuning":
            observation = measure(case, uuid.uuid4().hex, config)
            if observation.outcome == "blocked" and observation.upstream is None:
                blocked.append(case.id)
    check("RUN-002", len(blocked) > 0, f"{len(blocked)} blocked inert controls, no upstream")
    print(json.dumps(results))


@unittest.skipUnless(os.environ.get("WAFSCOPE_RUN_LIVE") == "1", "Compose only")
class LiveChecklist(unittest.TestCase):
    def test_isolated_probes(self):
        project = "check-" + uuid.uuid4().hex
        env = dict(os.environ, PL="1", WAFSCOPE_IMAGE=project+":local")

        def compose(*args, expected=0):
            p = subprocess.run(["docker", "compose", "-p", project, *args],
                               env=env, text=True, stdout=subprocess.PIPE, timeout=300)
            self.assertEqual(p.returncode, expected, p.stdout[-500:])
            return p.stdout

        self.addCleanup(compose, "--profile", "evaluation", "down", "-v")
        compose("build", "--no-cache", "shop")
        up = ("up", "-d", "--wait", "shop", "waf")
        compose(*up)
        run = ("run", "--rm", "--no-deps", "-T", "--entrypoint", "python", "runner")
        for service in ("shop", "waf"):
            info = json.loads(subprocess.check_output(
                ["docker", "inspect", compose("ps", "-q", service).strip()]))[0]
            host = info["HostConfig"]
            self.assertEqual(info["Config"]["User"], "10001:10001")
            self.assertIn("ALL", [v.upper() for v in host["CapDrop"]])
            self.assertFalse(host["PortBindings"])
            if service == "shop":
                shop_id = info["Id"]
                self.assertEqual(host["NetworkMode"], "none")
            else:
                self.assertEqual(host["NetworkMode"], "container:" + shop_id)
        results = json.loads(compose(*run, "-c", "from tests.test_checklist_live import probe; probe()"))
        print("CHECKLIST", json.dumps(results), flush=True)
        compose("kill", "-s", "SIGKILL", "waf")
        state = json.loads(compose(*run, "-m", "wafscope", "doctor", expected=2))
        self.assertEqual(state["status"], "degraded")
        self.assertNotEqual(state["checks"]["waf_health"]["status"], "ok")
        print("WAF stopped and detected", flush=True)
        compose(*up)
        compose(*run, "-m", "wafscope", "doctor")
        compose(*run, "-c", "import sys; sys.exit(7)", expected=7)
        compose("--profile", "evaluation", "down", "-v")
        self.assertFalse(compose("ps", "-aq").strip())
        self.assertTrue(all(value[0] for value in results.values()), results)


class HostCapability(unittest.TestCase):
    def test_directory_symlink_capability(self):
        from pathlib import Path
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            link = Path(tmp) / 'link'
            target = Path(tmp) / 'directory'
            target.mkdir()
            try:
                link.symlink_to(target, target_is_directory=True)
            except OSError as error:
                if os.name == 'nt' and getattr(error, 'winerror', 0) == 1314:
                    self.skipTest('Windows runner lacks symlink permission')
                raise
            self.assertTrue(link.samefile(target))
