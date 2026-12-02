"""AIRT sealed-runner relay: forwards every TCP connection it accepts to ONE fixed upstream, the AIRT scope proxy on
the host (host.docker.internal:<port>), and to nothing else. Python standard library only; shipped in the image
(nothing is downloaded when the container starts).

    relay.py --listen 0.0.0.0:3128 --upstream host.docker.internal:PORT
    relay.py --probe 127.0.0.1:3128          exit 0 when something accepts there (used to wait for the relay)

The destination never comes from a client: it is the --upstream argument and cannot change while the relay runs. The
scope proxy behind it decides what may leave (403 + X-AIRT-Blocked otherwise).
"""
import argparse
import select
import signal
import socket
import socketserver
import sys
import threading

IDLE_S = 120


def hostport(text):
    host, sep, port = text.rpartition(":")
    if not sep or not host or not port.isdigit() or not 0 < int(port) < 65536 or "/" in host or " " in host:
        raise argparse.ArgumentTypeError(f"'{text}' is not host:port")
    return host, int(port)


def pipe(a, b):
    socks = [a, b]
    try:
        while True:
            ready, _, bad = select.select(socks, [], socks, IDLE_S)
            if bad or not ready:
                return
            for s in ready:
                data = s.recv(65536)
                if not data:
                    return
                (b if s is a else a).sendall(data)
    except OSError:
        pass
    finally:
        for s in socks:
            try:
                s.close()
            except OSError:
                pass


def serve(listen, upstream):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                up = socket.create_connection(upstream, timeout=10)
            except OSError:
                self.request.close()
                return
            pipe(self.request, up)

    class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
        daemon_threads = True
        allow_reuse_address = True

    srv = Server(listen, Handler)
    signal.signal(signal.SIGTERM, lambda *a: threading.Thread(target=srv.shutdown, daemon=True).start())
    srv.serve_forever()


def main():
    ap = argparse.ArgumentParser(description="forward one TCP port to the AIRT scope proxy")
    ap.add_argument("--listen", type=hostport)
    ap.add_argument("--upstream", type=hostport)
    ap.add_argument("--probe", type=hostport)
    a = ap.parse_args()
    if a.probe:
        try:
            socket.create_connection(a.probe, timeout=2).close()
            return 0
        except OSError:
            return 1
    if not a.listen or not a.upstream:
        ap.error("--listen and --upstream are required")
    serve(a.listen, a.upstream)
    return 0


if __name__ == "__main__":
    sys.exit(main())
