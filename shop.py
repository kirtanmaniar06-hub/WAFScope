"""Stateless test shop. A response header proves that the upstream was reached."""

from http.server import BaseHTTPRequestHandler, HTTPServer


class Shop(BaseHTTPRequestHandler):
    def respond(self):
        # Finish reading the bounded request before replying. Closing with
        # unread data can reset the upstream connection and cause a 502.
        length = self.headers.get("Content-Length", "0")
        if not length.isdecimal() or len(length) > 10:
            return self.send_error(400)
        size = int(length)
        if size > 1024 * 1024:
            return self.send_error(413)
        if len(self.rfile.read(size)) != size:
            return self.send_error(400)
        self.send_response(403 if self.path == "/members" else 200)
        self.send_header("X-Shop", "reached")
        self.end_headers()
        self.wfile.write(b"Local shop")

    do_GET = do_POST = do_LABCHECK = respond


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 18081), Shop).serve_forever()
