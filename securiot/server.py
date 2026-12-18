"""Secure gateway server: authentication -> session -> encrypted, integrity-checked, replay-safe data."""
import collections
import json
import socket
import socketserver
import threading
import time

from cryptography.exceptions import InvalidTag

from . import crypto
from .protocol import ProtocolError, b64, recv_msg, send_msg, unb64
from .registry import DeviceRegistry


class Session:
    def __init__(self, sid, device_id, k_c2s, k_s2c, now):
        self.sid, self.device_id = sid, device_id
        self.k_c2s, self.k_s2c = k_c2s, k_s2c
        self.expect_seq = 1          # next device->server sequence number
        self.reply_seq = 1
        self.created = self.last_seen = now


class SecureServer:
    def __init__(self, registry: DeviceRegistry, host="127.0.0.1", port=0,
                 idle_timeout=30.0, max_lifetime=300.0, max_failures=5, lockout=30.0):
        self.registry = registry
        self.idle_timeout, self.max_lifetime = idle_timeout, max_lifetime
        self.max_failures, self.lockout = max_failures, lockout
        self.sessions = {}
        self.failures = {}           # device_id -> (count, locked_until)
        self.readings = []           # most recent accepted, verified payloads (bounded)
        self.events = []             # most recent audit-log entries (bounded)
        self.event_counts = collections.Counter()      # lifetime totals, unaffected by the bounds
        self.reading_counts = collections.Counter()    # lifetime accepted readings per device
        self.max_kept = 5000
        self._lock = threading.Lock()
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                outer._serve(self.request)

        class Srv(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._srv = Srv((host, port), Handler)
        self.address = self._srv.server_address

    # ---- lifecycle
    def start(self):
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self._srv.shutdown()
        self._srv.server_close()

    # ---- audit
    def log(self, event, device=None, detail=""):
        with self._lock:
            self.events.append({"t": time.time(), "event": event, "device": device, "detail": detail})
            self.event_counts[event] += 1
            if len(self.events) > self.max_kept:
                del self.events[: len(self.events) - self.max_kept]

    def count(self, event):
        with self._lock:
            return self.event_counts[event]

    # ---- connection handling
    def _serve(self, sock):
        sock.settimeout(self.idle_timeout)
        session = None
        try:
            hello = recv_msg(sock)
            if hello.get("t") != "hello":
                return self._reject(sock, None, "protocol", "expected hello")
            device_id = str(hello.get("id", ""))
            nc = unb64(hello.get("nc", ""))
            if len(nc) != crypto.NONCE_LEN:
                return self._reject(sock, device_id, "protocol", "bad nonce")
            if self._locked(device_id):
                return self._reject(sock, device_id, "locked_out", "too many failed attempts")
            ns = crypto.new_nonce()
            send_msg(sock, {"t": "challenge", "ns": b64(ns)})   # sent even for unknown ids: no enumeration oracle

            auth = recv_msg(sock)
            key = self.registry.key_for(device_id)
            if auth.get("t") != "auth" or key is None:
                self._fail(device_id)
                return self._reject(sock, device_id, "auth_failed", "unknown device or bad message")
            expected = crypto.mac(key, b"C", device_id.encode(), nc, ns)
            if not crypto.mac_equal(expected, unb64(auth.get("proof", ""))):
                self._fail(device_id)
                return self._reject(sock, device_id, "auth_failed", "bad proof")

            sid = crypto.new_nonce(8)
            k_c2s, k_s2c = crypto.derive_session_keys(key, nc, ns)
            session = Session(sid, device_id, k_c2s, k_s2c, time.time())
            with self._lock:
                self.sessions[sid] = session
                self.failures.pop(device_id, None)
            send_msg(sock, {"t": "auth_ok", "sid": b64(sid),
                            "proof": b64(crypto.mac(key, b"S", device_id.encode(), nc, ns, sid))})
            self.log("session_open", device_id)
            self._data_loop(sock, session)
        except (ConnectionError, socket.timeout, ProtocolError, OSError):
            pass
        finally:
            if session is not None:
                with self._lock:
                    self.sessions.pop(session.sid, None)
                self.log("session_close", session.device_id)

    def _data_loop(self, sock, s: Session):
        while True:
            msg = recv_msg(sock)
            now = time.time()
            if msg.get("t") == "close":
                return
            if msg.get("t") != "data":
                return self._reject(sock, s.device_id, "protocol", "unexpected message")
            if now - s.last_seen > self.idle_timeout or now - s.created > self.max_lifetime:
                return self._reject(sock, s.device_id, "session_expired", "")
            if unb64(msg.get("sid", "")) != s.sid:
                return self._reject(sock, s.device_id, "bad_session", "sid mismatch")
            seq = msg.get("seq")
            if not isinstance(seq, int) or seq != s.expect_seq:
                return self._reject(sock, s.device_id, "replay_or_reorder", f"seq={seq} expected={s.expect_seq}")
            aad = s.sid + seq.to_bytes(8, "big") + b"c2s"
            try:
                pt = crypto.open_(s.k_c2s, seq, aad, unb64(msg.get("ct", "")))
                payload = json.loads(pt)
            except (InvalidTag, ValueError, ProtocolError):
                return self._reject(sock, s.device_id, "integrity_failure", f"seq={seq}")
            s.expect_seq += 1
            s.last_seen = now
            with self._lock:
                self.readings.append({"t": now, "device": s.device_id, "seq": seq, "payload": payload})
                self.reading_counts[s.device_id] += 1
                if len(self.readings) > self.max_kept:
                    del self.readings[: len(self.readings) - self.max_kept]
            rseq = s.reply_seq
            s.reply_seq += 1
            ack = crypto.seal(s.k_s2c, rseq, s.sid + rseq.to_bytes(8, "big") + b"s2c",
                              json.dumps({"ack": seq}).encode())
            send_msg(sock, {"t": "ack", "seq": rseq, "ct": b64(ack)})

    # ---- helpers
    def _reject(self, sock, device, reason, detail):
        self.log(reason, device, detail)
        try:
            send_msg(sock, {"t": "error", "reason": reason})
        except OSError:
            pass

    def _fail(self, device_id):
        with self._lock:
            n, _ = self.failures.get(device_id, (0, 0))
            n += 1
            until = time.time() + self.lockout if n >= self.max_failures else 0
            self.failures[device_id] = (n, until)

    def clear_failures(self, device_id):
        """Administrative reset, e.g. when a device is restored after revocation."""
        with self._lock:
            self.failures.pop(device_id, None)

    def _locked(self, device_id):
        with self._lock:
            n, until = self.failures.get(device_id, (0, 0))
        if until and time.time() < until:
            return True
        if until and time.time() >= until:
            with self._lock:
                self.failures.pop(device_id, None)
        return False
