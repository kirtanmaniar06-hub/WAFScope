"""Stateless test shop. A response header proves that the upstream was reached."""

from http.server import BaseHTTPRequestHandler, HTTPServer


class Shop(BaseHTTPRequestHandler):
    def respond(self):
        self.send_response(403 if self.path == "/members" else 200)
        self.send_header("X-Shop", "reached")
        self.end_headers()
        self.wfile.write(b"Local shop")

    do_GET = do_POST = do_LABCHECK = respond


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 18081), Shop).serve_forever()
