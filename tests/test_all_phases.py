"""WAFScope | Three-phase suite | Check request handling, firewall decisions and deployment.

Run from the repository root with python -m unittest tests.test_all_phases -v.
Set WAFSCOPE_RUN_LIVE=1 to include the live Docker checks.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import tempfile
import threading
import unittest
import uuid
from email.message import Message
from hashlib import sha256
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

import firewall
import shop
from tests.integration import test_firewall as integration
from tests.smoke import smoke


REPO_ROOT = Path(__file__).resolve().parents[1]
RUN_LIVE = os.environ.get("WAFSCOPE_RUN_LIVE") == "1"


def headers(**items):
    message = Message()
    for name, value in items.items():
        message[name] = value
    return message


def audit_event(status=200, marker="phase-test", method="GET", uri="/ready", ids=()):
    return {
        "request": {
            "method": method,
            "uri": uri,
            "headers": {"X-Lab-ID": marker},
        },
        "response": {"http_code": status},
        "messages": [{"details": {"ruleId": str(rule)}} for rule in ids],
    }


# ============================================================================
# PHASE 1 — P0: critical correctness
# ============================================================================

class Phase1ShopRequestBodyBoundaries(unittest.TestCase):
    """Direct tests of shop.read_body(); no server or Docker required."""

    def test_no_framing_means_empty_body(self):
        self.assertEqual(shop.read_body(headers(), io.BytesIO()), 0)

    def test_zero_content_length(self):
        self.assertEqual(
            shop.read_body(headers(**{"Content-Length": "0"}), io.BytesIO()), 0
        )

    def test_valid_content_length(self):
        self.assertEqual(
            shop.read_body(headers(**{"Content-Length": "4"}), io.BytesIO(b"data")), 4
        )

    def test_exact_body_limit_is_accepted(self):
        body = b"x" * shop.LIMIT
        self.assertEqual(
            shop.read_body(headers(**{"Content-Length": str(shop.LIMIT)}), io.BytesIO(body)),
            shop.LIMIT,
        )

    def test_body_over_limit_is_rejected(self):
        with self.assertRaises(OverflowError):
            shop.read_body(
                headers(**{"Content-Length": str(shop.LIMIT + 1)}), io.BytesIO()
            )

    def test_incomplete_content_length_body_is_rejected(self):
        with self.assertRaises(ValueError):
            shop.read_body(headers(**{"Content-Length": "5"}), io.BytesIO(b"abc"))

    def test_invalid_content_length_values_are_rejected(self):
        for value in ("-1", "abc", "", " 1", "1 ", "1, 1", "1.0", "+1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                shop.read_body(
                    headers(**{"Content-Length": value}), io.BytesIO(b"x" * 8)
                )

    def test_duplicate_content_length_is_rejected(self):
        h = headers()
        h["Content-Length"] = "1"
        h["Content-Length"] = "1"
        with self.assertRaises(ValueError):
            shop.read_body(h, io.BytesIO(b"xx"))

    def test_conflicting_content_length_is_rejected(self):
        h = headers()
        h["Content-Length"] = "1"
        h["Content-Length"] = "2"
        with self.assertRaises(ValueError):
            shop.read_body(h, io.BytesIO(b"xx"))

    def test_single_chunk(self):
        h = headers(**{"Transfer-Encoding": "chunked"})
        self.assertEqual(shop.read_body(h, io.BytesIO(b"3\r\nabc\r\n0\r\n\r\n")), 3)

    def test_multiple_chunks(self):
        h = headers(**{"Transfer-Encoding": "chunked"})
        self.assertEqual(
            shop.read_body(h, io.BytesIO(b"2\r\nab\r\n3\r\ncde\r\n0\r\n\r\n")), 5
        )

    def test_empty_chunked_body(self):
        h = headers(**{"Transfer-Encoding": "chunked"})
        self.assertEqual(shop.read_body(h, io.BytesIO(b"0\r\n\r\n")), 0)

    def test_chunk_extension_is_accepted(self):
        h = headers(**{"Transfer-Encoding": "chunked"})
        self.assertEqual(
            shop.read_body(h, io.BytesIO(b"3;name=value\r\nabc\r\n0\r\n\r\n")), 3
        )

    def test_exact_chunked_limit_is_accepted(self):
        h = headers(**{"Transfer-Encoding": "chunked"})
        body = f"{shop.LIMIT:x}\r\n".encode() + b"x" * shop.LIMIT + b"\r\n0\r\n\r\n"
        self.assertEqual(shop.read_body(h, io.BytesIO(body)), shop.LIMIT)

    def test_chunked_body_over_limit_is_rejected(self):
        h = headers(**{"Transfer-Encoding": "chunked"})
        stream = io.BytesIO(f"{shop.LIMIT + 1:x}\r\n".encode())
        with self.assertRaises(OverflowError):
            shop.read_body(h, stream)

    def test_invalid_chunk_size_is_rejected(self):
        h = headers(**{"Transfer-Encoding": "chunked"})
        for payload in (b"xyz\r\n", b"-1\r\n", b"\r\n", b"0x10\r\n"):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                shop.read_body(h, io.BytesIO(payload))

    def test_chunk_size_line_requires_crlf(self):
        h = headers(**{"Transfer-Encoding": "chunked"})
        with self.assertRaises(ValueError):
            shop.read_body(h, io.BytesIO(b"1\nx\r\n0\r\n\r\n"))

    def test_incomplete_chunk_data_is_rejected(self):
        h = headers(**{"Transfer-Encoding": "chunked"})
        with self.assertRaises(ValueError):
            shop.read_body(h, io.BytesIO(b"3\r\nab"))

    def test_chunk_data_terminator_is_required(self):
        h = headers(**{"Transfer-Encoding": "chunked"})
        with self.assertRaises(ValueError):
            shop.read_body(h, io.BytesIO(b"1\r\nxXX0\r\n\r\n"))

    def test_malformed_trailer_is_rejected(self):
        h = headers(**{"Transfer-Encoding": "chunked"})
        with self.assertRaises(ValueError):
            shop.read_body(h, io.BytesIO(b"0\r\nnot-a-header\r\n\r\n"))

    def test_trailer_limit(self):
        h = headers(**{"Transfer-Encoding": "chunked"})
        accepted = b"0\r\n" + (b"X-Test: ok\r\n" * 31) + b"\r\n"
        self.assertEqual(shop.read_body(h, io.BytesIO(accepted)), 0)
        rejected = b"0\r\n" + (b"X-Test: ok\r\n" * 32) + b"\r\n"
        with self.assertRaises(ValueError):
            shop.read_body(h, io.BytesIO(rejected))

    def test_oversized_chunk_framing_line_is_rejected(self):
        h = headers(**{"Transfer-Encoding": "chunked"})
        with self.assertRaises(ValueError):
            shop.read_body(h, io.BytesIO(b"1;" + b"x" * 1024 + b"\r\n"))

    def test_chunk_framing_work_is_bounded(self):
        h = headers(**{"Transfer-Encoding": "chunked"})
        # 4097 non-terminal chunks exhaust the framing-loop budget.
        frame = b"1\r\nx\r\n"
        with self.assertRaises((OverflowError, ValueError)):
            shop.read_body(h, io.BytesIO(frame * 4098))

    def test_duplicate_transfer_encoding_is_rejected(self):
        h = headers()
        h["Transfer-Encoding"] = "chunked"
        h["Transfer-Encoding"] = "chunked"
        with self.assertRaises(ValueError):
            shop.read_body(h, io.BytesIO(b"0\r\n\r\n"))

    def test_unsupported_transfer_encoding_is_rejected(self):
        with self.assertRaises(ValueError):
            shop.read_body(
                headers(**{"Transfer-Encoding": "gzip"}), io.BytesIO(b"")
            )

    def test_content_length_and_transfer_encoding_conflict_is_rejected(self):
        h = headers()
        h["Content-Length"] = "0"
        h["Transfer-Encoding"] = "chunked"
        with self.assertRaises(ValueError):
            shop.read_body(h, io.BytesIO(b"0\r\n\r\n"))


class Phase1ShopHTTPBehaviour(unittest.TestCase):
    """Local shop method, response marker and slow-client isolation checks."""

    def setUp(self):
        self.server = shop.ShopServer(("127.0.0.1", 0), shop.Shop)
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.02}
        )
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.thread.join, 2)
        self.addCleanup(self.server.shutdown)

    def request(self, method, path):
        conn = HTTPConnection(*self.server.server_address, timeout=2)
        try:
            conn.request(method, path)
            response = conn.getresponse()
            result = (response.status, response.getheader("X-Shop"),
                      response.getheader("X-Shop-Bytes"), response.read())
            return result
        finally:
            conn.close()

    def test_supported_methods_reach_shop(self):
        for method in ("GET", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS", "LABCHECK"):
            with self.subTest(method=method):
                status, marker, _, body = self.request(method, "/catalog")
                self.assertEqual(status, 200)
                self.assertEqual(marker, "reached")
                self.assertEqual(body, b"" if method == "HEAD" else b"Local shop")

    def test_members_path_is_application_denied(self):
        status, marker, _, body = self.request("GET", "/members?next=1")
        self.assertEqual(status, 403)
        self.assertEqual(marker, "reached")
        self.assertEqual(body, b"Local shop")

    def test_slow_client_does_not_block_another_request(self):
        import socket
        slow = socket.create_connection(self.server.server_address, timeout=2)
        self.addCleanup(slow.close)
        slow.sendall(
            b"POST /checkout HTTP/1.0\r\nContent-Length: 10\r\n\r\na"
        )
        status, marker, _, _ = self.request("GET", "/ready")
        self.assertEqual((status, marker), (200, "reached"))
        slow.sendall(b"b" * 9)
        slow.recv(1024)


class Phase1FirewallConfiguration(unittest.TestCase):
    """Exercise firewall.start() with a fake Debian CRS tree; never launch NGINX."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "root"
        self.runtime = Path(self.temp.name) / "runtime"
        rules = self.root / "usr/share/modsecurity-crs/rules"
        settings = self.root / "etc/modsecurity/crs"
        rules.mkdir(parents=True)
        settings.mkdir(parents=True)
        (rules / "901-setup.conf").write_text("# setup\n")
        (rules / "920-protocol.conf").write_text("# protocol\n")
        (settings / "crs-setup.conf").write_text("# settings\n")
        module = self.root / "usr/lib/nginx/modules"
        module.mkdir(parents=True)
        (module / "ngx_http_modsecurity_module.so").touch()
        (self.root / "usr/sbin").mkdir(parents=True)
        (self.root / "usr/sbin/nginx").touch()

    def test_generates_modsecurity_and_nginx_config_for_valid_level(self):
        old_cwd = Path.cwd()
        self.addCleanup(os.chdir, old_cwd)
        os.chdir(self.temp.name)
        self.enterContext(patch.object(firewall.subprocess, "run"))
        self.enterContext(patch.object(firewall, "check_listeners"))
        with patch.object(firewall, "rotate_audit"), patch.object(
            firewall.os, "execl"
        ) as execl:
            try:
                firewall.start(self.root, 3, self.runtime)
            except OSError as error:
                if os.name == "nt" and getattr(error, "winerror", None) == 1314:
                    self.skipTest("Windows denied directory symlinks. Run this check on Linux.")
                raise
        config = (self.runtime / "lab.conf").read_text(encoding="utf-8")
        nginx = (self.runtime / "nginx.conf").read_text(encoding="utf-8")
        self.assertIn(f"SecRequestBodyLimit {shop.LIMIT}", config)
        self.assertIn(f"SecRequestBodyNoFilesLimit {shop.LIMIT}", config)
        self.assertIn("SecRequestBodyLimitAction Reject", config)
        self.assertIn("SecAuditLogFormat JSON", config)
        self.assertIn("SecAuditLogParts ABFHZ", config)
        self.assertIn("setvar:tx.paranoia_level=3", config)
        self.assertIn("Include crs/920-protocol.conf", config)
        self.assertIn("listen 127.0.0.1:18082", nginx)
        self.assertIn("listen 127.0.0.1:18080", nginx)
        self.assertIn("proxy_pass http://127.0.0.1:18081", nginx)
        self.assertTrue((self.runtime / "evidence").is_symlink())
        self.assertTrue((self.runtime / "crs").is_symlink())
        self.assertTrue((self.runtime / "settings").is_symlink())
        execl.assert_called_once()

    def test_missing_crs_rules_fails_before_nginx_exec(self):
        rules = self.root / "usr/share/modsecurity-crs/rules"
        for item in rules.iterdir():
            item.unlink()
        old_cwd = Path.cwd()
        self.addCleanup(os.chdir, old_cwd)
        with patch.object(firewall, "rotate_audit"), patch.object(
            firewall.os, "execl"
        ) as execl:
            with self.assertRaisesRegex(RuntimeError, "Expected Debian CRS 3"):
                firewall.start(self.root, 1, self.runtime)
        execl.assert_not_called()

    def test_wrong_first_crs_rule_fails_closed(self):
        rules = self.root / "usr/share/modsecurity-crs/rules"
        (rules / "901-setup.conf").unlink()
        (rules / "000-other.conf").write_text("# wrong layout\n")
        old_cwd = Path.cwd()
        self.addCleanup(os.chdir, old_cwd)
        with patch.object(firewall, "rotate_audit"), patch.object(
            firewall.os, "execl"
        ):
            with self.assertRaises(RuntimeError):
                firewall.start(self.root, 1, self.runtime)

    def test_audit_rotation_keeps_one_previous_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.json"
            path.write_text("old")
            firewall.rotate_audit(path)
            self.assertEqual(path.read_bytes(), b"")
            self.assertEqual(path.with_suffix(".previous").read_text(encoding="utf-8"), "old")
            path.write_text("new")
            firewall.rotate_audit(path)
            self.assertEqual(path.with_suffix(".previous").read_text(encoding="utf-8"), "new")
            self.assertEqual(path.read_bytes(), b"")


class Phase1AuditCorrelation(unittest.TestCase):
    def test_audit_marker_lookup(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.json"
            tx = audit_event(marker="wanted")
            path.write_bytes(json.dumps({"transaction": tx}).encode() + b"\n")
            self.assertEqual(smoke.lookup(path, "wanted", 0), tx)
            self.assertIsNone(smoke.lookup(path, "missing", 0))

    def test_duplicate_audit_marker_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.json"
            row = json.dumps({"transaction": audit_event()}).encode() + b"\n"
            path.write_bytes(row + row)
            with self.assertRaisesRegex(ValueError, "duplicate audit marker"):
                smoke.lookup(path, "phase-test", 0)

    def test_partial_trailing_audit_record_is_ignored(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.json"
            good = json.dumps({"transaction": audit_event()}).encode() + b"\n"
            path.write_bytes(good + b'{"transaction":')
            self.assertEqual(smoke.lookup(path, "phase-test", 0), audit_event())

    def test_audit_offset_after_rotation_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.json"
            path.write_bytes(b"old record\n")
            offset, identity = smoke.checkpoint(path)
            path.rename(path.with_suffix(".previous"))
            path.write_bytes(b"new\n")
            with self.assertRaisesRegex(ValueError, "truncated or rotated"):
                smoke.lookup(path, "phase-test", offset, identity)

    def test_audit_invalid_complete_json_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.json"
            path.write_bytes(b"not-json\n")
            with self.assertRaises(ValueError):
                smoke.lookup(path, "phase-test", 0)

    def test_classifier_distinguishes_shop_denial_and_waf_block(self):
        self.assertEqual(
            smoke.classify(403, True, audit_event(status=403))[0], "shop-denied"
        )
        self.assertEqual(
            smoke.classify(403, False, audit_event(status=403, ids=("949110",)))[0],
            "blocked",
        )
        self.assertEqual(smoke.classify(403, False, None)[0], "invalid")


# ============================================================================
# PHASE 2 — P1: security and integration correctness
# ============================================================================

class Phase2DecisionAndPolicy(unittest.TestCase):
    def test_upstream_200_is_allowed(self):
        self.assertEqual(
            smoke.classify(200, True, audit_event(status=200))[0], "allowed"
        )

    def test_status_mismatch_is_invalid(self):
        self.assertEqual(
            smoke.classify(200, True, audit_event(status=403))[0], "invalid"
        )

    def test_block_requires_blocking_evaluation_rule(self):
        self.assertEqual(
            smoke.classify(403, False, audit_event(status=403, ids=("911100",)))[0],
            "invalid",
        )
        self.assertEqual(
            smoke.classify(
                403, False, audit_event(status=403, ids=("911100", "949110"))
            )[0],
            "blocked",
        )

    def test_active_paranoia_level_is_verified(self):
        tx = {
            "messages": [
                {"details": {"ruleId": "10002"}, "message": "Active PL 3"}
            ]
        }
        smoke.verify_level(tx, 3)
        with self.assertRaisesRegex(ValueError, "Active paranoia level differs"):
            smoke.verify_level(tx, 2)

    def test_method_policy_uses_rule_911100(self):
        tx = audit_event(status=403, method="PUT", uri="/profile",
                         ids=("911100", "949110"))
        outcome, rules = smoke.classify(403, False, tx)
        self.assertEqual(outcome, "blocked")
        self.assertIn("911100", rules)
        self.assertIn("949110", rules)

    def test_path_fidelity_requires_same_path_and_valid_decision(self):
        self.assertTrue(integration.path_matches("/catalog", "/catalog", "allowed"))
        self.assertTrue(integration.path_matches("/catalog", "/catalog", "blocked"))
        self.assertFalse(integration.path_matches("/catalog", "/other", "allowed"))
        self.assertFalse(integration.path_matches("/catalog", "/catalog", "invalid"))

    def test_integration_send_flags_wrong_method_or_uri(self):
        tx = audit_event(method="GET", uri="/other")
        with patch.object(integration, "checkpoint", return_value=(0, (1, 2))), \
             patch.object(integration, "lookup", return_value=tx), \
             patch.object(integration, "HTTPConnection") as client:
            response = client.return_value.getresponse.return_value
            response.status = 200
            receipt = {
                "X-Shop": "reached", "X-Lab-Upstream": "200",
                "X-Shop-Target": sha256(b"/ready").hexdigest(),
            }
            tx["response"]["headers"] = receipt
            response.getheader.side_effect = receipt.get
            response.read.return_value = b""
            outcome, _, _, _ = integration.send(Path("audit"), "GET", "/ready")
            self.assertEqual(outcome, "invalid")

    def test_post_byte_count_must_match_utf8_bytes(self):
        tx = audit_event(method="POST", uri="/checkout")
        with patch.object(integration, "checkpoint", return_value=(0, (1, 2))), \
             patch.object(integration, "lookup", return_value=tx), \
             patch.object(integration, "HTTPConnection") as client:
            response = client.return_value.getresponse.return_value
            response.status = 200
            receipt = {
                "X-Shop": "reached", "X-Shop-Bytes": "2",
                "X-Lab-Upstream": "200",
                "X-Shop-Target": sha256(b"/checkout").hexdigest(),
            }
            tx["response"]["headers"] = receipt
            response.getheader.side_effect = receipt.get
            response.read.return_value = b""
            outcome, _, _, _ = integration.send(
                Path("audit"), "POST", "/checkout", "é"
            )
            self.assertEqual(outcome, "allowed")

    def test_post_byte_count_mismatch_invalidates_result(self):
        tx = audit_event(method="POST", uri="/checkout")
        with patch.object(integration, "checkpoint", return_value=(0, (1, 2))), \
             patch.object(integration, "lookup", return_value=tx), \
             patch.object(integration, "HTTPConnection") as client:
            response = client.return_value.getresponse.return_value
            response.status = 200
            receipt = {
                "X-Shop": "reached", "X-Shop-Bytes": "1",
                "X-Lab-Upstream": "200",
                "X-Shop-Target": sha256(b"/checkout").hexdigest(),
            }
            tx["response"]["headers"] = receipt
            response.getheader.side_effect = receipt.get
            response.read.return_value = b""
            outcome, _, _, _ = integration.send(
                Path("audit"), "POST", "/checkout", "é"
            )
            self.assertEqual(outcome, "invalid")

    def test_concurrent_count_records_transport_failure_as_failed_case(self):
        with patch.object(integration, "send", side_effect=OSError("offline")):
            self.assertEqual(integration.concurrent_count(Path("audit")), 0)


class Phase2RegressionCoverageInventory(unittest.TestCase):
    """
    Validate that the repository's current fixed controls remain present.
    These are control-presence checks, not claims of broad SQLi/XSS coverage.
    """

    def test_smoke_cases_are_fixed_local_controls(self):
        self.assertEqual(len(smoke.CASES), 10)
        self.assertIn(("LABCHECK", "/cart", "blocked"), smoke.CASES)
        self.assertIn(("LABCHECK", "/checkout", "blocked"), smoke.CASES)

    def test_integration_contains_cafe_level_canary_and_method_policy(self):
        source = (REPO_ROOT / "tests/integration/test_firewall.py").read_text(encoding="utf-8")
        self.assertIn("/search?q=caf%C3%A9", source)
        self.assertIn('"PUT"', source)
        self.assertIn('"DELETE"', source)
        self.assertIn('"911100"', source)

    def test_known_pl4_json_false_positive_is_not_relabelled_as_success(self):
        source = (REPO_ROOT / ".github/workflows/lab.yml").read_text(encoding="utf-8")
        self.assertIn("T4 POST json x30", source)
        self.assertIn("920273", source)
        self.assertIn("949110", source)
        self.assertIn("Issue 6 reproduced", source)

    def test_no_claim_of_sqli_or_xss_dataset_in_current_smoke_controls(self):
        # Current smoke tests are fixed local controls; PRD describes broader
        # future dataset classes, but those import/evaluation modules are not
        # part of this Day-1 implementation.
        self.assertFalse(any("sql" in path.lower() or "<script" in path.lower()
                             for _, path, _ in smoke.CASES))


# ============================================================================
# PHASE 3 — P2: deployment reliability
# ============================================================================

class Phase3DeploymentConfiguration(unittest.TestCase):
    def test_compose_has_no_published_host_ports(self):
        compose = (REPO_ROOT / "compose.yaml").read_text(encoding="utf-8")
        self.assertNotRegex(compose, r"(?m)^\s+ports\s*:")
        self.assertIn("network_mode: none", compose)
        self.assertIn('network_mode: "service:shop"', compose)

    def test_compose_drops_capabilities_and_disables_privilege_escalation(self):
        compose = (REPO_ROOT / "compose.yaml").read_text(encoding="utf-8")
        self.assertIn("cap_drop: [ALL]", compose)
        self.assertIn("no-new-privileges:true", compose)

    def test_compose_has_shop_and_waf_healthchecks(self):
        compose = (REPO_ROOT / "compose.yaml").read_text(encoding="utf-8")
        self.assertIn("healthcheck:", compose)
        self.assertIn("/healthz", compose)
        self.assertIn("/ready", compose)

    def test_audit_volume_is_mounted_read_only_for_smoke(self):
        compose = (REPO_ROOT / "compose.yaml").read_text(encoding="utf-8")
        self.assertIn('volumes: ["audit:/evidence:ro"]', compose)

    def test_ci_runs_windows_unit_and_ubuntu_docker_jobs(self):
        workflow = (REPO_ROOT / ".github/workflows/lab.yml").read_text(encoding="utf-8")
        self.assertIn("runs-on: windows-latest", workflow)
        self.assertIn("runs-on: ubuntu-latest", workflow)
        self.assertIn("docker compose config -q", workflow)
        self.assertIn("python -m unittest -v", workflow)

    def test_ci_checks_all_configured_levels_and_pl4_finding(self):
        workflow = (REPO_ROOT / ".github/workflows/lab.yml").read_text(encoding="utf-8")
        self.assertIn("for level in 1 2 3", workflow)
        self.assertIn('PL: "4"', workflow)
        self.assertIn("920273", workflow)
        self.assertIn("949110", workflow)

    def test_dockerfile_exists_and_defines_image(self):
        dockerfile = REPO_ROOT / "Dockerfile"
        self.assertTrue(dockerfile.is_file())
        source = dockerfile.read_text(encoding="utf-8")
        self.assertTrue("FROM " in source)


@unittest.skipUnless(RUN_LIVE, "set WAFSCOPE_RUN_LIVE=1 to run Docker checks")
class Phase3LiveCompose(unittest.TestCase):
    """Opt-in tests: require Docker Engine and Compose v2."""

    def setUp(self):
        # Isolate containers and volumes from any existing developer session.
        self.compose = ["docker", "compose", "-p", "wafscope-test-" + uuid.uuid4().hex]

        self.env = {**os.environ, "PL": "1", "WAFSCOPE_IMAGE": self.compose[-1] + ":local"}

    def run_compose(self, *args, capture=False):
        return subprocess.run(
            [*self.compose, *args],
            cwd=REPO_ROOT,
            env=self.env,
            stdout=subprocess.PIPE if capture else None,
            timeout=900,
            check=True,
        )

    def test_docker_compose_config_validates(self):
        self.run_compose("config", "-q")

    def test_docker_compose_builds_shop_image(self):
        self.run_compose("build", "shop")

    def test_bundled_dataset_in_image(self):
        self.run_compose("build", "shop")
        self.run_compose(
            "run", "--rm", "--no-deps", "--workdir", "/opt/lab",
            "shop", "python", "-m", "unittest", "tests.unit.test_corpus", "-v"
        )

    def test_full_lab_smoke_at_pl1(self):
        self.addCleanup(
            subprocess.run, [*self.compose, "down", "-v"],
            cwd=REPO_ROOT, env=self.env, check=True, timeout=120
        )
        self.run_compose("up", "--build", "--abort-on-container-exit",
                         "--exit-code-from", "smoke")


    def test_tuning_replay_and_history(self):
        self.addCleanup(self.run_compose, "--profile", "evaluation", "down", "-v")
        self.run_compose("build", "shop")
        for level in (1, 3):
            self.env["PL"] = str(level)
            self.run_compose("up", "-d", "--wait", "shop", "waf")
            report = json.loads(self.run_compose(
                "run", "--rm", "--no-deps", "runner", capture=True
            ).stdout)
            self.assertEqual(report["status"], "completed")
            self.assertEqual(report["level"], level)
            self.assertEqual(report["completed"], 320)
            self.assertEqual(report["tn"] + report["fp"], 240)
            self.assertEqual(report["evidence_completeness"], 1)
            self.assertIsNone(report["detection_rate"])
            self.assertEqual(sum(v["verified"] for v in report["controls"].values()), 80)
            print("Tuning summary", json.dumps(report), flush=True)
            if level == 1:
                first = report
        self.assertNotEqual(first["config_hash"], report["config_hash"])
        saved = self.run_compose(
            "run", "--rm", "--no-deps", "runner", "--report",
            str(first["run_id"]), capture=True
        ).stdout
        self.assertEqual(json.loads(saved), first)

    def test_day2_cli_workflow(self):
        """Exercise the public CLI in a disposable project, including a cold restart."""
        self.addCleanup(self.run_compose, "--profile", "evaluation", "down", "-v")
        self.run_compose("build", "shop")
        inputs = Path(self.enterContext(tempfile.TemporaryDirectory()))
        request = {"method": "GET", "url": "https://shop.invalid/cart?csrf_token=PRIVATE"}
        (inputs / "cart.har").write_text(json.dumps({"log": {"entries": [{"request": request}]}}))
        (inputs / "catalog.log").write_text(
            'localhost - - [01/Jan/2027:10:00:00 +0000] "GET /catalog HTTP/1.1" 200 1 "-" "-"\n'
        )

        # Bind only synthetic files. TemporaryDirectory itself is private to the host user.
        mounts = []
        for fixture in sorted(inputs.iterdir()):
            fixture.chmod(0o644)
            mounts.extend(["-v", f"{fixture}:/inputs/{fixture.name}:ro"])

        def command(*args):
            result = self.run_compose(
                "run", "--rm", "--no-deps", "-T", *mounts,
                "--entrypoint", "python", "runner", "-m", "wafscope", *args, capture=True,
            ).stdout.decode()
            self.assertNotIn("PRIVATE", result)
            return result if args[-1] == "csv" else json.loads(result)

        up = ("up", "-d", "--wait", "shop", "waf")
        self.run_compose(*up)
        self.assertEqual(command("doctor")["status"], "ok")
        self.assertEqual(command("datasets", "validate", "datasets/default.jsonl",
                                 "--manifest", "datasets/manifest.json")["record_count"], 400)
        for kind, filename, flags in [
            ("--har", "cart.har", []),
            ("--log", "catalog.log", ["--reconstruct-get"]),
        ]:
            args = ("datasets", "import", kind, "/inputs/" + filename)
            self.assertEqual(command(*args, "--dry-run")["accepted"], 1)
            data = command(*args, "--confirm", "--label", "benign", "--name", filename, *flags)
            run = command("run", "--dataset", str(data["dataset_id"]), "--latency")
            self.assertEqual(run["tn"], 1)
            self.assertEqual(run["paired_latency"]["valid_pairs"], 20)
            rid = str(run["run_id"])
            self.assertEqual(command("export", "--run", rid, "--format", "json"), run)
            self.assertIn("case_id", command("export", "--run", rid, "--format", "csv"))

        # Model v1 on a separate copy in this disposable project's history volume.
        self.run_compose(
            "run", "--rm", "--no-deps", "--entrypoint", "python", "runner", "-c",
            "import sqlite3; src=sqlite3.connect('/history/history.sqlite'); "
            "dst=sqlite3.connect('/history/legacy.sqlite'); src.backup(dst); "
            "dst.executescript('DROP TABLE latency_runs; PRAGMA user_version=1;'); "
            "dst.close(); src.close()",
        )
        legacy = command("report", "--run", rid, "--db", "/history/legacy.sqlite")
        self.assertEqual(legacy, run | {"paired_latency": None})

        ids = []
        for level in ("1", "2", "3"):
            self.env["PL"] = level
            self.run_compose(*up)
            self.assertEqual(command("doctor")["status"], "ok")
            report = command("run", "--latency")
            self.assertEqual(report["completed"], 320)
            self.assertGreater(report["paired_latency"]["valid_pairs"], 0)
            ids.append(str(report["run_id"]))
            print("Verified tuning", level, report["fp"], report["paired_latency"], flush=True)

        self.run_compose("down")
        self.run_compose(*up)
        self.assertEqual(len(command("history")), 5)
        self.assertEqual(command("report", "--run", rid), run)
        diff = command("compare", "--base", ids[0], "--candidate", ids[2])
        self.assertEqual(diff["validity"]["mode"], "comparable")
        self.assertTrue(diff["cases"]["new_false_positives"])
        self.assertIsNotNone(diff["metric_deltas"]["median_paired_overhead_ms"]["delta"])

    def test_recovery_and_rotation(self):
        # Only operate on the unique project created by this test.
        self.addCleanup(self.run_compose, "down", "-v")
        self.run_compose("build", "shop")
        up = ("up", "-d", "--wait", "--wait-timeout", "90", "shop", "waf")
        self.run_compose(*up)
        self.run_compose("run", "--rm", "--no-deps", "smoke")
        for action in (("kill", "-s", "SIGKILL", "waf"), ("stop", "waf", "shop")):
            before = self.run_compose(
                "exec", "-T", "waf", "cat", "/evidence/audit.json", capture=True
            ).stdout
            self.assertEqual(len(before.splitlines()), len(smoke.CASES) + 1)
            self.run_compose(*action)
            self.run_compose(*up)
            previous = self.run_compose(
                "exec", "-T", "waf", "cat", "/evidence/audit.previous", capture=True
            ).stdout
            self.assertEqual(sha256(before).digest(), sha256(previous).digest())
            self.run_compose("exec", "-T", "waf", "test", "!", "-s", "/evidence/audit.json")
            self.run_compose("run", "--rm", "--no-deps", "smoke")


if __name__ == "__main__":
    unittest.main(verbosity=2)
