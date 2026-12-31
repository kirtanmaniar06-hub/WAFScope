"""WAFScope | Evidence and request framing | Reject ambiguous input."""

from email.message import Message
from io import BytesIO
from pathlib import Path
import tempfile
import unittest

from shop import read_body
from tests.smoke.smoke import classify, lookup
from tests.unit.test_smoke import event


class Integrity(unittest.TestCase):
    def test_chunk_metadata(self):
        headers = Message()
        headers["Transfer-Encoding"] = "chunked"
        for metadata in (
            b";",
            b";name=",
            b";two words",
            b"\r\n: value",
            b"\r\nContent-Length: 0",
            b"\r\nTransfer-Encoding: chunked",
        ):
            with self.subTest(metadata=metadata), self.assertRaises(ValueError):
                read_body(headers, BytesIO(b"0" + metadata + b"\r\n\r\n"))

    def test_inconsistent_block(self):
        self.assertEqual(classify(403, True, event(403, "949110"))[0], "invalid")

    def test_bad_structure(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.json"
            for row in (b"{}", b'{"transaction":{"request":{"headers":[]}}}'):
                path.write_bytes(row + b"\n")
                with self.assertRaisesRegex(ValueError, "audit"):
                    lookup(path, "test", 0)
        self.assertEqual(classify(200, True, {"response": {}})[0], "invalid")
