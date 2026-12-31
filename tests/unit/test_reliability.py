"""WAFScope | Reliability tests | Check startup, log rotation and request handling."""

import io
import json
import socket
import tempfile
import threading
import unittest
from email.message import Message
from http.client import HTTPConnection, IncompleteRead, BadStatusLine
from pathlib import Path
from unittest.mock import patch

import firewall
import shop
from tests.integration import test_firewall as suite
from tests.smoke import smoke


class Audit(unittest.TestCase):
    def test_offset_inside_previous_write(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.json"

            def row(marker):
                tx = {"request": {"headers": {"X-Lab-ID": marker}}}
                return json.dumps({"transaction": tx}).encode() + b"\n"

            path.write_bytes(row("old")[:12])
            offset = path.stat().st_size
            self.assertIsNone(smoke.lookup(path, "new", offset))
            with path.open("ab") as out:
                out.write(row("old")[12:] + row("new"))
            self.assertIsNotNone(smoke.lookup(path, "new", offset))

    def test_corrupt_complete_line_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.json"
            path.write_bytes(b"bad record\n")
            with self.assertRaises(ValueError):
                smoke.lookup(path, "new", 0)

    def test_bounded_history(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.json"
            for data in (b"first", b"second"):
                path.write_bytes(data)
                firewall.rotate_audit(path)
                self.assertEqual(path.read_bytes(), b"")
                self.assertEqual(path.with_suffix(".previous").read_bytes(), data)
            self.assertEqual(len(list(path.parent.iterdir())), 2)


class Startup(unittest.TestCase):
    @patch("sys.argv", ["suite", "--level", "99"])
    def test_invalid_level(self):
        with patch("sys.stderr", io.StringIO()), patch.object(
            suite, "send", side_effect=AssertionError
        ):
            with self.assertRaises(SystemExit) as error:
                suite.main()
            self.assertEqual(error.exception.code, 2)

    @patch("sys.argv", ["suite", "--level", "2"])
    def test_wrong_level_before_cases(self):
        tx = {"messages": [{"message": "Active PL 1", "details": {"ruleId": "10002"}}]}
        with patch.object(suite, "send", return_value=("allowed", [], 200, tx)) as send:
            with self.assertRaisesRegex(ValueError, "Active paranoia level differs"):
                suite.main()
            send.assert_called_once()

    def test_http_retry(self):
        tx = {"messages": [{"message": "Active PL 2", "details": {"ruleId": "10002"}}]}
        with patch.object(
            suite, "send", side_effect=[BadStatusLine("bad"), ("allowed", [], 200, tx)]
        ), patch.object(suite.time, "sleep"):
            suite.wait_ready(None, 2)

    def test_post_error_counted(self):
        with patch.object(suite, "send", side_effect=IncompleteRead(b"")):
            self.assertEqual(suite.post_results(None, "", {}), {"IncompleteRead": 30})


class Framing(unittest.TestCase):
    def test_chunk_limits_and_incomplete_body(self):
        headers = Message()
        headers["Transfer-Encoding"] = "chunked"
        with self.assertRaises(OverflowError):
            shop.read_body(headers, io.BytesIO(b"100001\r\n"))
        with self.assertRaises(ValueError):
            shop.read_body(headers, io.BytesIO(b"3\r\na"))
        headers["Content-Length"] = "1"
        with self.assertRaises(ValueError):
            shop.read_body(headers, io.BytesIO(b"0\r\n\r\n"))

    def test_length_limit(self):
        headers = Message()
        headers["Content-Length"] = str(shop.LIMIT + 1)
        with self.assertRaises(OverflowError):
            shop.read_body(headers, io.BytesIO())


class ShopTests(unittest.TestCase):
    def setUp(self):
        self.server = shop.ShopServer(("127.0.0.1", 0), shop.Shop)
        thread = threading.Thread(target=self.server.serve_forever, args=(0.02,))
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def test_chunked_checkout(self):
        conn = HTTPConnection(*self.server.server_address, timeout=2)
        self.addCleanup(conn.close)
        conn.request(
            "POST",
            "/checkout",
            body=iter([b"a" * 65536, b"b" * 65536]),
            encode_chunked=True,
        )
        res = conn.getresponse()
        self.assertEqual(res.status, 200)
        self.assertEqual(res.getheader("X-Shop-Bytes"), "131072")
        res.read()

    def test_slow_client_does_not_block_ready(self):
        slow = socket.create_connection(self.server.server_address, timeout=2)
        self.addCleanup(slow.close)
        slow.sendall(b"POST /checkout HTTP/1.0\r\nContent-Length: 10\r\n\r\na")
        conn = HTTPConnection(*self.server.server_address, timeout=2)
        self.addCleanup(conn.close)
        conn.request("GET", "/ready")
        self.assertEqual(conn.getresponse().status, 200)
        slow.sendall(b"b" * 9)
        slow.recv(1024)

    def test_methods_and_members(self):
        for method in ("GET", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS"):
            for path, status in (("/profile", 200), ("/members?next=1", 403)):
                with self.subTest(method=method, path=path):
                    conn = HTTPConnection(*self.server.server_address, timeout=2)
                    try:
                        conn.request(method, path)
                        response = conn.getresponse()
                        self.assertEqual(response.status, status)
                        self.assertEqual(response.getheader("X-Shop"), "reached")
                        self.assertEqual(
                            response.read(), b"" if method == "HEAD" else b"Local shop"
                        )
                    finally:
                        conn.close()
