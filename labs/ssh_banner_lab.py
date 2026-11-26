import socketserver


class BannerHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        try:
            self.request.sendall(b"SSH-2.0-InfraInspectLab_1.0\r\n")
        except OSError:
            pass


class BannerServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    try:
        with BannerServer(("127.0.0.1", 2222), BannerHandler) as server:
            print("SSH banner simulator: 127.0.0.1:2222")
            print("Sends a sample banner only; no SSH handshake or login.")
            print("Leave this terminal running. Press Ctrl+C to stop.")
            server.serve_forever()
    except KeyboardInterrupt:
        print("\nBanner simulator stopped.")
    except OSError as error:
        raise SystemExit(f"Could not start banner simulator: {error}")
