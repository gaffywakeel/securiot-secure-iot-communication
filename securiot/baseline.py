"""Insecure baseline: plaintext, trusts whatever device id is claimed (the weak deployment from Chapter One)."""
import socket
import socketserver
import threading

from .protocol import ProtocolError, recv_msg, send_msg


class BaselineServer:
    def __init__(self, host="127.0.0.1", port=0):
        self.readings = []
        self._lock = threading.Lock()
        outer = self

        class H(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    while True:
                        m = recv_msg(self.request)
                        if m.get("t") == "close":
                            return
                        with outer._lock:
                            outer.readings.append({"device": m.get("id"), "payload": m.get("payload")})
                        send_msg(self.request, {"t": "ack"})
                except (ConnectionError, ProtocolError, OSError):
                    pass

        class S(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._srv = S((host, port), H)
        self.address = self._srv.server_address

    def start(self):
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self._srv.shutdown()
        self._srv.server_close()


class BaselineDevice:
    def __init__(self, device_id, address):
        self.device_id, self.address = device_id, address
        self.bytes_sent = 0

    def connect(self):
        self.sock = socket.create_connection(self.address, timeout=10)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return self

    def send(self, payload):
        self.bytes_sent += send_msg(self.sock, {"t": "data", "id": self.device_id, "payload": payload})
        return recv_msg(self.sock)

    def close(self):
        try:
            send_msg(self.sock, {"t": "close"})
            self.sock.close()
        except OSError:
            pass
