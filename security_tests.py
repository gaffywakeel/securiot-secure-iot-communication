"""Attack scenarios run against the insecure baseline and the secure system.

Run:  python security_tests.py          -> prints table, writes results/security_results.json
      python -m unittest security_tests -> asserts the secure system blocks every attack
"""
import json
import os
import socket
import time
import unittest

from securiot import crypto
from securiot.baseline import BaselineDevice, BaselineServer
from securiot.client import AuthError, SecureDevice
from securiot.protocol import ProtocolError, b64, recv_msg, send_msg
from securiot.proxy import AttackProxy
from securiot.registry import DeviceRegistry
from securiot.server import SecureServer

MARK = 42.17
READING = {"sensor": "temp", "value": MARK, "unit": "C"}
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")


def _secure_env(**kw):
    reg = DeviceRegistry()
    key = reg.register("node-01")
    srv = SecureServer(reg, **kw).start()
    return reg, key, srv


def _settle(cond, timeout=1.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.01)
    return cond()


# Each scenario returns (baseline_outcome, secure_outcome); outcome is "ATTACK SUCCEEDED" or "BLOCKED".
SUCCEEDED, BLOCKED = "ATTACK SUCCEEDED", "BLOCKED"


def eavesdropping():
    needle = str(MARK).encode()
    b = BaselineServer().start()
    p = AttackProxy(b.address)
    d = BaselineDevice("node-01", p.address).connect()
    d.send(READING); d.close(); time.sleep(0.1)
    base = SUCCEEDED if any(needle in f for _, f in p.captured) else BLOCKED
    p.stop(); b.stop()

    _, key, s = _secure_env()
    p = AttackProxy(s.address)
    d = SecureDevice("node-01", key, p.address).connect()
    d.send(READING); d.close(); time.sleep(0.1)
    sec = SUCCEEDED if any(needle in f for _, f in p.captured) else BLOCKED
    p.stop(); s.stop()
    return base, sec


def tampering():
    def flip_plain(direction, idx, frame):
        return frame.replace(b"42.17", b"99.99") if direction == "up" else frame

    b = BaselineServer().start()
    p = AttackProxy(b.address, flip_plain)
    d = BaselineDevice("node-01", p.address).connect()
    d.send(READING); d.close(); time.sleep(0.1)
    base = SUCCEEDED if any(r["payload"]["value"] == 99.99 for r in b.readings) else BLOCKED
    p.stop(); b.stop()

    def flip_cipher(direction, idx, frame):
        if direction == "up" and b'"t":"data"' in frame:
            i = frame.index(b'"ct":"') + 8        # inside the base64 ciphertext
            frame = frame[:i] + bytes([frame[i] ^ 0x01]) + frame[i + 1:]
        return frame

    _, key, s = _secure_env()
    p = AttackProxy(s.address, flip_cipher)
    d = SecureDevice("node-01", key, p.address).connect()
    try:
        d.send(READING)
    except (AuthError, ConnectionError, ProtocolError):
        pass
    d.close(); _settle(lambda: s.count("integrity_failure") > 0)
    sec = BLOCKED if (not s.readings and s.count("integrity_failure") == 1) else SUCCEEDED
    p.stop(); s.stop()
    return base, sec


def replay():
    # Baseline: attacker re-sends a captured frame; it is accepted a second time.
    b = BaselineServer().start()
    p = AttackProxy(b.address)
    d = BaselineDevice("node-01", p.address).connect()
    d.send(READING); d.close(); time.sleep(0.1)
    frame = [f for dr, f in p.captured if dr == "up" and b'"data"' in f][0]
    c = socket.create_connection(b.address); c.sendall(frame); recv_msg(c); c.close(); time.sleep(0.1)
    base = SUCCEEDED if len(b.readings) == 2 else BLOCKED
    p.stop(); b.stop()

    # Secure: (a) re-send frame inside the live session, (b) replay the whole captured exchange on a new connection.
    _, key, s = _secure_env()
    p = AttackProxy(s.address)
    d = SecureDevice("node-01", key, p.address).connect()
    d.send(READING)
    frame = [f for dr, f in p.captured if dr == "up" and b'"data"' in f][0]
    d.sock.sendall(frame)                               # (a) in-session replay
    _settle(lambda: s.count("replay_or_reorder") > 0)
    d.close()
    n_after_a = len(s.readings)
    uploaded = [f for dr, f in p.captured if dr == "up"]
    c = socket.create_connection(s.address)             # (b) cross-session replay
    c.settimeout(2)
    try:
        for f in uploaded:
            c.sendall(f)
            time.sleep(0.05)
    except OSError:
        pass
    time.sleep(0.2); c.close()
    sec = BLOCKED if (n_after_a == 1 and len(s.readings) == 1) else SUCCEEDED
    p.stop(); s.stop()
    return base, sec


def impersonation():
    b = BaselineServer().start()
    d = BaselineDevice("node-01", b.address).connect()   # attacker just claims the id
    d.send({"sensor": "temp", "value": -999}); d.close(); time.sleep(0.1)
    base = SUCCEEDED if b.readings else BLOCKED
    b.stop()

    _, key, s = _secure_env()
    outcomes = []
    for did, k in (("rogue-99", crypto.new_device_key()), ("node-01", crypto.new_device_key())):
        try:
            SecureDevice(did, k, s.address).connect().send({"value": -999})
            outcomes.append(SUCCEEDED)
        except (AuthError, ConnectionError, ProtocolError):
            outcomes.append(BLOCKED)
    sec = BLOCKED if outcomes == [BLOCKED, BLOCKED] and not s.readings else SUCCEEDED
    s.stop()
    return base, sec


def unauthenticated_injection():
    b = BaselineServer().start()
    c = socket.create_connection(b.address)
    send_msg(c, {"t": "data", "id": "node-01", "payload": {"cmd": "OPEN_VALVE"}}); recv_msg(c); c.close()
    base = SUCCEEDED if b.readings else BLOCKED
    b.stop()

    _, key, s = _secure_env()
    c = socket.create_connection(s.address); c.settimeout(2)
    send_msg(c, {"t": "data", "sid": b64(b"\x00" * 8), "seq": 1, "ct": b64(b"x" * 32)})
    try:
        recv_msg(c)
    except (ConnectionError, ProtocolError, socket.timeout, OSError):
        pass
    c.close(); time.sleep(0.1)
    sec = BLOCKED if not s.readings else SUCCEEDED
    s.stop()
    return base, sec


def forged_server():
    """Mutual authentication: a MITM that forges the server's auth_ok must be detected by the device."""
    def forge(direction, idx, frame):
        if direction == "down" and b'"auth_ok"' in frame:
            return frame.replace(b'"proof":"', b'"proof":"AAAA', 1)
        return frame

    _, key, s = _secure_env()
    p = AttackProxy(s.address, forge)
    try:
        SecureDevice("node-01", key, p.address).connect()
        sec = SUCCEEDED
    except (AuthError, ProtocolError, ConnectionError):
        sec = BLOCKED
    p.stop(); s.stop()
    return "N/A (no server authentication)", sec


def session_expiry():
    _, key, s = _secure_env(idle_timeout=0.4)
    d = SecureDevice("node-01", key, s.address).connect()
    d.send(READING)
    time.sleep(0.8)
    try:
        d.send(READING)
        sec = SUCCEEDED
    except (AuthError, ConnectionError, ProtocolError, OSError):
        sec = BLOCKED
    s.stop()
    return "N/A (no sessions)", sec


def brute_force_lockout():
    _, key, s = _secure_env(max_failures=3, lockout=5)
    for _ in range(3):
        try:
            SecureDevice("node-01", crypto.new_device_key(), s.address).connect()
        except (AuthError, ConnectionError, ProtocolError):
            pass
    try:
        SecureDevice("node-01", key, s.address).connect()   # even the right key is refused while locked
        sec = SUCCEEDED
    except (AuthError, ConnectionError, ProtocolError):
        sec = BLOCKED
    s.stop()
    return "N/A (unlimited guesses)", sec


def revoked_device():
    reg, key, s = _secure_env()
    SecureDevice("node-01", key, s.address).connect().close()
    reg.revoke("node-01")
    try:
        SecureDevice("node-01", key, s.address).connect()
        sec = SUCCEEDED
    except (AuthError, ConnectionError, ProtocolError):
        sec = BLOCKED
    s.stop()
    return "N/A (no revocation)", sec


SCENARIOS = [
    ("Eavesdropping (passive sniffing of sensor data)", eavesdropping),
    ("Message tampering (modify reading in transit)", tampering),
    ("Replay attack (re-send captured message)", replay),
    ("Device impersonation (unregistered / wrong key)", impersonation),
    ("Unauthenticated data injection (no handshake)", unauthenticated_injection),
    ("Forged server (fake auth_ok from MITM)", forged_server),
    ("Expired / idle session reuse", session_expiry),
    ("Credential brute force (lockout)", brute_force_lockout),
    ("Revoked device reconnects", revoked_device),
]


def run_all():
    rows = []
    for name, fn in SCENARIOS:
        base, sec = fn()
        rows.append({"scenario": name, "baseline": base, "secure": sec})
    return rows


class SecurityTests(unittest.TestCase):
    def test_functional_roundtrip(self):
        reg, key, s = _secure_env()
        d = SecureDevice("node-01", key, s.address).connect()
        for i in range(5):
            self.assertEqual(d.send({"i": i})["ack"], i + 1)
        d.close(); _settle(lambda: s.count("session_close") == 1)
        self.assertEqual([r["payload"]["i"] for r in s.readings], [0, 1, 2, 3, 4])
        s.stop()


for _name, _fn in SCENARIOS:
    def _mk(fn):
        def t(self):
            _, sec = fn()
            self.assertEqual(sec, BLOCKED)
        return t
    setattr(SecurityTests, "test_" + "".join(c if c.isalnum() else "_" for c in _name.split("(")[0].strip().lower()), _mk(_fn))


if __name__ == "__main__":
    rows = run_all()
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "security_results.json"), "w") as f:
        json.dump(rows, f, indent=2)
    w = max(len(r["scenario"]) for r in rows)
    print(f"{'Scenario'.ljust(w)} | {'Baseline'.ljust(30)} | Secure")
    for r in rows:
        print(f"{r['scenario'].ljust(w)} | {r['baseline'].ljust(30)} | {r['secure']}")
