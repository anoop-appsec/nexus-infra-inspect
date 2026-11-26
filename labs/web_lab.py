import argparse
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

PROJECT = Path(__file__).resolve().parent.parent


def main():
    parser = argparse.ArgumentParser(description="Infra Inspect localhost web lab.")
    parser.add_argument(
        "--case",
        choices=("baseline", "xfo-conflict", "cookie-no-secure", "options-unsupported"),
        default="baseline",
    )
    parser.add_argument("--port", type=int)
    parser.add_argument("--tls", action="store_true")
    parser.add_argument(
        "--cert",
        type=Path,
        default=PROJECT / "lab-tls/ca-test/server.crt",
    )
    parser.add_argument(
        "--key",
        type=Path,
        default=PROJECT / "lab-tls/ca-test/server.key",
    )
    args = parser.parse_args()

    port = args.port if args.port is not None else (8444 if args.tls else 8081)
    if not 1 <= port <= 65535:
        parser.error("Port must be between 1 and 65535.")

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(5)


        def route_response(self):
            path = urlsplit(self.path).path

            if path == "/":
                return 200, "text/html; charset=utf-8", (
                    "<!doctype html><html><head><title>Infra Inspect Lab</title>"
                    "</head><body><h1>Infra Inspect Lab</h1>"
                    '<a href="/login">Sample login page</a>'
                    "</body></html>"
                ).encode("utf-8")

            if path == "/login":
                return 200, "text/html; charset=utf-8", (
                    "<!doctype html><html><head><title>Lab Login</title>"
                    "</head><body><h1>Sample login</h1>"
                    "<p>Scanner fixture only. Do not enter real credentials.</p>"
                    '<form action="/login" method="post">'
                    '<label>Username <input name="username" autocomplete="off"></label>'
                    '<label>Password <input name="password" type="password" '
                    'autocomplete="off"></label>'
                    '<button type="submit" disabled>Demo only</button>'
                    "</form></body></html>"
                ).encode("utf-8")

            if path == "/api/status":
                return 200, "application/json", b'{"status":"ok","service":"infra-inspect-lab"}'

            return 404, "text/html; charset=utf-8", (
                b"<!doctype html><html><head><title>Not found</title></head>"
                b"<body><h1>Not found</h1></body></html>"
            )

        def send_page(self, include_body):
            status, content_type, body = self.route_response()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            if args.case == "xfo-conflict":
                self.send_header("X-Frame-Options", "SAMEORIGIN")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
            self.send_header("Permissions-Policy", "camera=(), microphone=()")

            if status == 200:
                self.send_header("Set-Cookie", "lab_one=demo; Path=/; HttpOnly")
                cookie = "lab_two=demo; Path=/; SameSite=None"
                if args.case != "cookie-no-secure":
                    cookie += "; Secure"
                self.send_header("Set-Cookie", cookie)

            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if include_body:
                self.wfile.write(body)

        def do_HEAD(self):
            self.send_page(include_body=False)

        def do_GET(self):
            self.send_page(include_body=True)

        def do_OPTIONS(self):
            if args.case == "options-unsupported":
                self.send_error(501, "OPTIONS deliberately unsupported")
                return

            status, _, _ = self.route_response()
            if status == 404:
                self.send_error(404, "Not found")
                return

            self.send_response(204)
            self.send_header("Allow", "GET, HEAD, OPTIONS")
            self.end_headers()

    context = None
    if args.tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            context.load_cert_chain(args.cert, args.key)
        except (OSError, ValueError) as error:
            parser.error(f"Could not load TLS certificate/key: {error}")

    class LabServer(ThreadingHTTPServer):
        daemon_threads = True

        def get_request(self):
            connection, address = super().get_request()
            connection.settimeout(5)
            if context is not None:
                try:
                    connection = context.wrap_socket(
                        connection, server_side=True
                    )
                except BaseException:
                    connection.close()
                    raise
            return connection, address

    scheme = "https" if args.tls else "http"
    try:
        with LabServer(("127.0.0.1", port), Handler) as server:
            print(f"Lab: {scheme}://127.0.0.1:{port}")
            print(f"Case: {args.case}")
            print("Loopback only. Press Ctrl+C to stop.")
            if args.tls:
                print(f"Certificate: {args.cert}")
                print("Loading a certificate does not verify its validity.")
            server.serve_forever()
    except KeyboardInterrupt:
        print("\nLab stopped.")
    except OSError as error:
        parser.error(f"Could not run lab server: {error}")


if __name__ == "__main__":
    main()
