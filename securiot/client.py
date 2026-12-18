"""Simulated IoT device (client node)."""
import json
import socket

from cryptography.exceptions import InvalidTag

from . import crypto
from .protocol import ProtocolError, b64, recv_msg, send_msg, unb64


class AuthError(Exception):
    pass


class SecureDevice:
    def __init__(self, device_id: str, key: bytes, address):
        self.device_id, self.key, self.address = device_id, key, address
        self.sock = None
        self.sid = None
        self.seq = 1
        self.bytes_sent = 0

    def connect(self, timeout=10.0):
        self.sock = socket.create_connection(self.address, timeout=timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        nc = crypto.new_nonce()
        self.bytes_sent += send_msg(self.sock, {"t": "hello", "id": self.device_id, "nc": b64(nc)})
        ch = recv_msg(self.sock)
        if ch.get("t") != "challenge":
            raise AuthError(ch.get("reason", "no challenge"))
        ns = unb64(ch["ns"])
        proof = crypto.mac(self.key, b"C", self.device_id.encode(), nc, ns)
        self.bytes_sent += send_msg(self.sock, {"t": "auth", "proof": b64(proof)})
        ok = recv_msg(self.sock)
        if ok.get("t") != "auth_ok":
            raise AuthError(ok.get("reason", "rejected"))
        sid = unb64(ok["sid"])
        expected = crypto.mac(self.key, b"S", self.device_id.encode(), nc, ns, sid)
        if not crypto.mac_equal(expected, unb64(ok["proof"])):   # mutual authentication
            raise AuthError("server failed to prove its identity")
        self.sid = sid
        self.k_c2s, self.k_s2c = crypto.derive_session_keys(self.key, nc, ns)
        return self

    def build_frame(self, payload: dict) -> dict:
        seq = self.seq
        ct = crypto.seal(self.k_c2s, seq, self.sid + seq.to_bytes(8, "big") + b"c2s",
                         json.dumps(payload, separators=(",", ":")).encode())
        return {"t": "data", "sid": b64(self.sid), "seq": seq, "ct": b64(ct)}

    def send(self, payload: dict) -> dict:
        frame = self.build_frame(payload)
        self.bytes_sent += send_msg(self.sock, frame)
        self.seq += 1
        reply = recv_msg(self.sock)
        if reply.get("t") == "error":
            raise AuthError(reply.get("reason", "error"))
        rseq = reply["seq"]
        try:
            pt = crypto.open_(self.k_s2c, rseq, self.sid + rseq.to_bytes(8, "big") + b"s2c", unb64(reply["ct"]))
        except InvalidTag as exc:
            raise ProtocolError("forged server reply") from exc
        return json.loads(pt)

    def close(self):
        try:
            send_msg(self.sock, {"t": "close"})
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass
