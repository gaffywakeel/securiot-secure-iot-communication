"""Live demo: normal secure session, what an eavesdropper sees, and a tampering attempt."""
import time

from securiot import crypto
from securiot.baseline import BaselineDevice, BaselineServer
from securiot.client import AuthError, SecureDevice
from securiot.protocol import ProtocolError, recv_msg, send_msg
from securiot.proxy import AttackProxy
from securiot.registry import DeviceRegistry
from securiot.server import SecureServer


def line(t=""):
    print(t, flush=True)


def show(frame: bytes, n=110):
    s = frame[4:].decode(errors="replace")
    return s if len(s) <= n else s[:n] + "..."


reading = {"sensor": "temp", "value": 42.17, "unit": "C"}

line("=== 1. PLAINTEXT BASELINE (no security) ===")
b = BaselineServer().start()
px = AttackProxy(b.address)
BaselineDevice("node-01", px.address).connect().send(reading)
time.sleep(0.2)
for d, f in px.captured[:1]:
    line(f"  attacker sniffs : {show(f)}")
line("  -> sensor value 42.17 is readable by anyone on the network")
px.stop(); b.stop()

line("\n=== 2. SECURE SYSTEM: normal operation ===")
reg = DeviceRegistry()
key = reg.register("node-01")
srv = SecureServer(reg).start()
px = AttackProxy(srv.address)
dev = SecureDevice("node-01", key, px.address).connect()
line(f"  node-01 authenticated, session id = {dev.sid.hex()}")
for v in (42.17, 42.31, 42.05):
    r = dev.send({"sensor": "temp", "value": v, "unit": "C"})
    line(f"  sent value {v}  -> server ack {r}")
dev.close(); time.sleep(0.2)
line("  server stored (verified) readings:")
for r in srv.readings:
    line(f"    {r['device']} seq={r['seq']} {r['payload']}")
line("  attacker sniffs the same traffic:")
for d, f in [c for c in px.captured if b'"data"' in c[1]][:1]:
    line(f"    {show(f)}")
line("  -> ciphertext only; the value 42.17 does not appear")
px.stop()

line("\n=== 3. ATTACKS against the secure system ===")
def attempt(name, fn):
    try:
        fn(); line(f"  {name:<42} ATTACK SUCCEEDED")
    except (AuthError, ProtocolError, ConnectionError, OSError) as e:
        line(f"  {name:<42} BLOCKED  ({e})")

attempt("unregistered device 'rogue-99'",
        lambda: SecureDevice("rogue-99", crypto.new_device_key(), srv.address).connect().send({"v": 1}))
attempt("registered id, wrong key",
        lambda: SecureDevice("node-01", crypto.new_device_key(), srv.address).connect().send({"v": 1}))

def flip(direction, idx, frame):
    if direction == "up" and b'"t":"data"' in frame:
        i = frame.index(b'"ct":"') + 8
        return frame[:i] + bytes([frame[i] ^ 1]) + frame[i + 1:]
    return frame
px2 = AttackProxy(srv.address, flip)
attempt("tampered ciphertext (1 bit flipped)",
        lambda: SecureDevice("node-01", key, px2.address).connect().send(reading))
px2.stop()

d2 = SecureDevice("node-01", key, srv.address).connect()
d2.send(reading)


def replay():
    frame = d2.build_frame(reading)
    frame["seq"] = 1            # re-use a sequence number the server has already accepted
    send_msg(d2.sock, frame)
    r = recv_msg(d2.sock)
    if r.get("t") == "error":
        raise AuthError(r["reason"])
attempt("replayed message (old sequence number)", replay)

time.sleep(0.2)
line("\n=== 4. SERVER AUDIT LOG ===")
for e in srv.events:
    if e["event"] not in ("session_close",):
        line(f"  {time.strftime('%H:%M:%S', time.localtime(e['t']))}  {e['event']:<18} device={e['device']}  {e['detail']}")
line(f"\n  readings accepted: {len(srv.readings)}   (all from authenticated, untampered sessions)")
srv.stop()
