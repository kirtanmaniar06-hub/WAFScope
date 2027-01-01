"""WAFScope | Request tests | Check request details, byte counts and audit offsets."""

from hashlib import sha256
from http.client import IncompleteRead
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from tests.integration import test_firewall as suite
from tests.smoke.smoke import lookup, checkpoint


class Fidelity(TestCase):
    def test_truncated(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "audit"
            path.write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "truncated or rotated"):
                lookup(path, "test", 10)

    def test_rotated_larger_file(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "audit"
            path.write_bytes(b"old")
            offset, identity = checkpoint(path)
            path.rename(path.with_suffix(".previous"))
            path.write_bytes(b"new file")
            with self.assertRaisesRegex(ValueError, "truncated or rotated"):
                lookup(path, "test", offset, identity)

    def test_path_needs_valid_decision(self):
        self.assertFalse(suite.path_matches("/catalog", "/catalog", "invalid"))
        self.assertTrue(suite.path_matches("/catalog", "/catalog", "blocked"))

    def test_single_transport_error(self):
        def fake(audit, method, path):
            if path == "/product/42":
                raise IncompleteRead(b"")
            return "allowed", [], 200, {"request": {"uri": path}}

        with patch.object(suite, "send", side_effect=fake):
            self.assertEqual(suite.concurrent_count(None), 99)

    def test_evidence_and_bytes(self):
        with TemporaryDirectory() as directory, patch.object(
            suite, "HTTPConnection"
        ) as client, patch.object(suite, "lookup") as lookup_tx:
            path = Path(directory) / "audit"
            path.touch()
            response = client.return_value.getresponse.return_value
            response.status = 200
            headers = {"X-Shop": "reached", "X-Lab-Upstream": "200",
                       "X-Shop-Target": sha256(b"/checkout").hexdigest()}
            response.getheader.side_effect = headers.get
            for method, uri, count, expected in [
                ("GET", "/checkout", "2", "invalid"),
                ("POST", "/other", "2", "invalid"),
                ("POST", "/checkout", None, "invalid"),
                ("POST", "/checkout", "1", "invalid"),
                ("POST", "/checkout", "2", "allowed"),
            ]:
                with self.subTest(method=method, uri=uri, count=count):
                    headers["X-Shop-Bytes"] = count
                    lookup_tx.return_value = {
                        "response": {"http_code": 200, "headers": headers},
                        "messages": [],
                        "request": {"uri": uri, "method": method},
                    }
                    self.assertEqual(
                        suite.send(path, "POST", "/checkout", "é")[0], expected
                    )
