"""Wire format: 4-byte big-endian length + UTF-8 JSON object. Binary fields are base64."""
import base64
import json
import socket
import struct

MAX_FRAME = 64 * 1024


class ProtocolError(Exception):
    pass


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def unb64(s: str) -> bytes:
    try:
        return base64.b64decode(s.encode("ascii"), validate=True)
    except Exception as exc:  # noqa: BLE001
        raise ProtocolError("bad base64") from exc


def send_msg(sock: socket.socket, obj: dict) -> int:
    body = json.dumps(obj, separators=(",", ":")).encode()
    sock.sendall(struct.pack(">I", len(body)) + body)
    return 4 + len(body)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed")
        buf += chunk
    return bytes(buf)


def recv_msg(sock: socket.socket) -> dict:
    (n,) = struct.unpack(">I", _recv_exact(sock, 4))
    if n > MAX_FRAME:
        raise ProtocolError("frame too large")
    try:
        obj = json.loads(_recv_exact(sock, n))
    except ValueError as exc:
        raise ProtocolError("bad json") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("frame is not an object")
    return obj
