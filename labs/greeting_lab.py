import socketserver
import threading
from contextlib import ExitStack


class GreetingHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        try:
            self.request.sendall(self.server.greeting)
        except OSError:
            pass


class GreetingServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


CASES = (
    (2121, b"220 InfraInspectLab FTP ready\r\n"),
    (2525, b"220 mail.lab ESMTP ready\r\n"),
    (2626, b"220 Service ready\r\n"),
)


def main():
    servers = []
    workers = []
    try:
        with ExitStack() as stack:
            for port, greeting in CASES:
                server = stack.enter_context(
                    GreetingServer(("127.0.0.1", port), GreetingHandler)
                )
                server.greeting = greeting
                servers.append(server)

            try:
                for server in servers:
                    worker = threading.Thread(
                        target=server.serve_forever,
                        daemon=True,
                    )
                    worker.start()
                    workers.append((server, worker))
                    print(
                        f"127.0.0.1:{server.server_address[1]} -> "
                        f"{server.greeting.decode('ascii').strip()}",
                        flush=True,
                    )

                print("Greeting simulators only; no login or mail functions.")
                print("Leave running. Press Ctrl+C to stop.", flush=True)
                threading.Event().wait()
            finally:
                for server, worker in workers:
                    server.shutdown()
                    worker.join()
    except KeyboardInterrupt:
        print("\nGreeting lab stopped.")
    except OSError as error:
        raise SystemExit(f"Could not start greeting lab: {error}")


if __name__ == "__main__":
    main()
