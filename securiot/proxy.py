"""Man-in-the-middle relay used to act as the attacker in security tests."""
import socket
import socketserver
import struct
import threading

from .protocol import MAX_FRAME


class AttackProxy:
    """Relays frames between device and server, recording every frame in `captured`.
    `mutate(direction, index, frame_bytes) -> bytes` may alter frames before forwarding."""

    def __init__(self, upstream, mutate=None):
        self.upstream, self.mutate = upstream, mutate
        self.captured = []           # (direction, raw frame bytes incl. 4-byte length)
        self._lock = threading.Lock()
        outer = self

        class H(socketserver.BaseRequestHandler):
            def handle(self):
                up = socket.create_connection(outer.upstream, timeout=10)
                t = threading.Thread(target=outer._pump, args=(self.request, up, "up"), daemon=True)
                t.start()
                outer._pump(up, self.request, "down")
                t.join(timeout=1)
                up.close()

        class S(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._srv = S(("127.0.0.1", 0), H)
        self.address = self._srv.server_address
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()

    def _pump(self, src, dst, direction):
        idx = 0
        try:
            while True:
                hdr = self._exact(src, 4)
                (n,) = struct.unpack(">I", hdr)
                if n > MAX_FRAME:
                    return
                frame = hdr + self._exact(src, n)
                with self._lock:
                    self.captured.append((direction, frame))
                if self.mutate:
                    frame = self.mutate(direction, idx, frame)
                idx += 1
                dst.sendall(frame)
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    @staticmethod
    def _exact(s, n):
        b = bytearray()
        while len(b) < n:
            c = s.recv(n - len(b))
            if not c:
                raise ConnectionError
            b += c
        return bytes(b)

    def stop(self):
        self._srv.shutdown()
        self._srv.server_close()
