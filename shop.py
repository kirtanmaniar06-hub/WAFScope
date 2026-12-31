"""WAFScope | Test shop | Handle local requests and report how many body bytes arrived."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import re
from urllib.parse import urlsplit

LIMIT = 1024 * 1024


class ShopServer(ThreadingHTTPServer):
    request_queue_size = 32


def consume(stream, size):
    if size > LIMIT:
        raise OverflowError
    if len(stream.read(size)) != size:
        raise ValueError
    return size


def read_body(headers, stream):
    lengths = headers.get_all("Content-Length", [])
    encodings = headers.get_all("Transfer-Encoding", [])
    if not encodings:
        if not lengths:
            return 0
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,10}", lengths[0]):
            raise ValueError
        return consume(stream, int(lengths[0]))

    if lengths or len(encodings) != 1 or encodings[0].lower() != "chunked":
        raise ValueError
    total = 0
    # Limit framing work as well as decoded bytes. Ignore bounded trailers.
    for _ in range(4097):
        line = stream.readline(1025)
        if (
            not re.fullmatch(rb"[0-9a-fA-F]{1,16}(?:;[^\r\n]*)?\r\n", line)
            or len(line) > 1024
        ):
            raise ValueError
        size = int(line.split(b";", 1)[0], 16)
        if not size:
            for _ in range(32):
                trailer = stream.readline(1025)
                if trailer == b"\r\n":
                    return total
                if (
                    not trailer.endswith(b"\r\n")
                    or b":" not in trailer
                    or len(trailer) > 1024
                ):
                    raise ValueError
            raise ValueError
        if total + size > LIMIT:
            raise OverflowError
        total += consume(stream, size)
        if stream.read(2) != b"\r\n":
            raise ValueError
    raise OverflowError


class Shop(BaseHTTPRequestHandler):
    timeout = 5

    def respond(self):
        try:
            size = read_body(self.headers, self.rfile)
        except ValueError:
            return self.send_error(400)
        except OverflowError:
            return self.send_error(413)
        self.send_response(403 if urlsplit(self.path).path == "/members" else 200)
        self.send_header("X-Shop", "reached")
        self.send_header("X-Shop-Bytes", str(size))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b"Local shop")

    do_GET = do_POST = do_LABCHECK = do_HEAD = respond
    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = respond


if __name__ == "__main__":
    ShopServer(("127.0.0.1", 18081), Shop).serve_forever()
