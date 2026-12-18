"""SecurIoT gateway with a live web dashboard.

This is the working gateway, not a canned demo:
  * the secure server listens on --secure-port and accepts any registered device (see device_client.py)
  * devices are registered / revoked / restored from the dashboard; the registry is saved to --registry
  * every number and log line comes from the running server (no hard-coded values)
  * --simulate N starts N built-in simulated sensors so the page is not empty; use --simulate 0 for real devices only

Run:  python dashboard.py [--http-port 8765] [--secure-port 9000] [--registry registry.json] [--simulate 3]
"""
import argparse
import json
import os
import random
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from securiot import crypto
from securiot.client import AuthError, SecureDevice
from securiot.protocol import ProtocolError, b64, recv_msg, send_msg
from securiot.proxy import AttackProxy
from securiot.registry import DeviceRegistry
from securiot.server import SecureServer

REJECT = {"auth_failed", "integrity_failure", "replay_or_reorder", "locked_out", "bad_session", "session_expired", "protocol"}
SIM_PROFILES = [("temperature", "C", 22.0, 1.5), ("humidity", "%RH", 41.0, 4.0), ("pressure", "hPa", 1013.0, 2.5),
                ("light", "lux", 320.0, 40.0), ("co2", "ppm", 520.0, 30.0)]
ID_OK = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")


class Gateway:
    def __init__(self, a):
        self.a = a
        self.lock = threading.Lock()
        self.registry = DeviceRegistry()
        self.revoked = {}            # id -> key, so a revoked device can be restored
        self.names = {}              # id -> created time
        self.sim_ids = []
        self.attack_log = []
        self.sim_on = True
        self.tamper_next = threading.Event()
        self._load()
        self.server = SecureServer(self.registry, host=a.host, port=a.secure_port,
                                   max_failures=4, lockout=10).start()
        self.tap = AttackProxy(self.server.address, self._mutate)
        self.started = time.time()
        for i in range(a.simulate):
            did = f"node-{i + 1:02d}"
            if self.registry.key_for(did) is None and did not in self.revoked:
                self._register(did)
            self.sim_ids.append(did)
            threading.Thread(target=self._sim_loop, args=(did, SIM_PROFILES[i % len(SIM_PROFILES)]), daemon=True).start()

    # ---------------------------------------------------------- persistence
    def _load(self):
        if os.path.exists(self.a.registry):
            with open(self.a.registry) as f:
                d = json.load(f)
            for k, v in d.get("active", {}).items():
                self.registry.register(k, bytes.fromhex(v))
            self.revoked = {k: bytes.fromhex(v) for k, v in d.get("revoked", {}).items()}

    def _save(self):
        active = {k: self.registry.key_for(k).hex() for k in self._active_ids()}
        tmp = self.a.registry + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"active": active, "revoked": {k: v.hex() for k, v in self.revoked.items()}}, f, indent=2)
        os.replace(tmp, self.a.registry)

    def _active_ids(self):
        return [k for k in self.registry._keys]            # registry has no public listing; read-only use

    # ---------------------------------------------------------- device management
    def _register(self, did):
        key = self.registry.register(did)
        self.names[did] = time.time()
        self._save()
        return key

    def register(self, did):
        if not did or len(did) > 32 or any(c not in ID_OK for c in did):
            raise ValueError("Device ID must be 1-32 characters: letters, digits, - or _")
        if self.registry.key_for(did) is not None or did in self.revoked:
            raise ValueError("That device ID already exists")
        return self._register(did).hex()

    def revoke(self, did):
        key = self.registry.key_for(did)
        if key is None:
            raise ValueError("Unknown or already revoked device")
        self.registry.revoke(did)
        self.revoked[did] = key
        self._save()
        for s in list(self.server.sessions.values()):          # cut live sessions of that device
            if s.device_id == did:
                s.expect_seq = -1                               # next message fails the sequence check
        return {"revoked": did}

    def restore(self, did):
        key = self.revoked.pop(did, None)
        if key is None:
            raise ValueError("Device is not revoked")
        self.registry.register(did, key)
        self.server.clear_failures(did)
        self._save()
        return {"restored": did}

    # ---------------------------------------------------------- built-in simulated sensors
    def _mutate(self, direction, idx, frame):
        if direction == "up" and self.tamper_next.is_set() and b'"t":"data"' in frame:
            self.tamper_next.clear()
            i = frame.index(b'"ct":"') + 8
            return frame[:i] + bytes([frame[i] ^ 1]) + frame[i + 1:]
        return frame

    def _sim_loop(self, did, prof):
        sensor, unit, base, jitter = prof
        while True:
            try:
                if not self.sim_on:
                    time.sleep(0.5); continue
                key = self.registry.key_for(did)
                if key is None:                      # revoked: keep retrying so the rejection is visible
                    key = self.revoked.get(did, b"\x00" * 32)
                dev = SecureDevice(did, key, self.tap.address).connect()
                while self.sim_on:
                    dev.send({"sensor": sensor, "value": round(base + random.uniform(-jitter, jitter), 2), "unit": unit})
                    time.sleep(1.2)
                dev.close()
            except AuthError:
                time.sleep(2)
            except (ProtocolError, ConnectionError, OSError):
                time.sleep(1)

    # ---------------------------------------------------------- security test console
    def _res(self, name, blocked, reason):
        r = {"t": time.time(), "attack": name, "blocked": blocked, "reason": reason}
        with self.lock:
            self.attack_log.append(r)
            del self.attack_log[:-50]
        return r

    def _wait(self, kind, before, timeout=4.0):
        end = time.time() + timeout
        while time.time() < end:
            if self.server.count(kind) > before:
                return True
            time.sleep(0.05)
        return False

    def attack(self, name):
        sv = self.server
        if name == "impersonate":
            b = sv.count("auth_failed")
            try:
                SecureDevice("rogue-99", crypto.new_device_key(), sv.address).connect()
                return self._res("Impersonation: unregistered device", False, "accepted!")
            except (AuthError, ConnectionError, ProtocolError):
                return self._res("Impersonation: unregistered device", self._wait("auth_failed", b), "auth_failed")
        if name == "wrongkey":
            target = (self.sim_ids or self._active_ids() or ["node-01"])[0]
            try:
                SecureDevice(target, crypto.new_device_key(), sv.address).connect()
                return self._res(f"Stolen ID {target}, wrong key", False, "accepted!")
            except (AuthError, ConnectionError, ProtocolError) as e:
                return self._res(f"Stolen ID {target}, wrong key", True, str(e) or "auth_failed")
        if name == "inject":
            c = socket.create_connection(sv.address); c.settimeout(2)
            send_msg(c, {"t": "data", "sid": b64(b"\x00" * 8), "seq": 1, "ct": b64(b"x" * 32)})
            try:
                r = recv_msg(c)
            except (ConnectionError, ProtocolError, OSError):
                r = {}
            c.close()
            return self._res("Data injection without handshake", r.get("t") == "error", r.get("reason", "closed"))
        if name == "tamper":
            b = sv.count("integrity_failure")
            self.tamper_next.set()
            ok = self._wait("integrity_failure", b, 6)
            self.tamper_next.clear()
            return self._res("Tampering: bit flipped in transit", ok,
                             "integrity_failure" if ok else "no simulated traffic to tamper with (start the simulator)")
        if name == "replay":
            frames = [f for d, f in self.tap.captured if d == "up"]
            idx = [i for i, f in enumerate(frames) if b'"t":"hello"' in f]
            if not idx:
                return self._res("Replay of captured session", False, "nothing captured yet")
            b = sv.count("auth_failed") + sv.count("protocol")
            c = socket.create_connection(sv.address); c.settimeout(2)
            try:
                for f in frames[idx[-1]:][:4]:
                    c.sendall(f); time.sleep(0.05)
            except OSError:
                pass
            time.sleep(0.3); c.close()
            return self._res("Replay of captured session",
                             sv.count("auth_failed") + sv.count("protocol") > b, "auth_failed (fresh server nonce)")
        raise ValueError("unknown attack")

    # ---------------------------------------------------------- state for the page
    def state(self):
        sv = self.server
        now = time.time()
        with sv._lock:
            sessions = {s.device_id: s for s in sv.sessions.values()}
            readings = list(sv.readings[-400:])
            counts = dict(sv.reading_counts)
        last = {}
        for r in readings:
            last[r["device"]] = r
        devices = []
        for did in sorted(set(self._active_ids()) | set(self.revoked)):
            s = sessions.get(did)
            r = last.get(did)
            state = "revoked" if did in self.revoked else ("online" if s else "offline")
            devices.append({
                "id": did, "state": state, "simulated": did in self.sim_ids,
                "session": s.sid.hex() if s else None,
                "last": f"{r['payload'].get('value')} {r['payload'].get('unit', '')}".strip() if r else None,
                "sensor": r["payload"].get("sensor") if r else None,
                "last_t": r["t"] if r else None, "count": counts.get(did, 0)})
        evs = [e for e in sv.events if e["event"] != "session_close"][-60:][::-1]
        wire = [f[4:].decode(errors="replace") for d, f in self.tap.captured if d == "up" and b'"t":"data"' in f][-4:][::-1]
        ec = sv.event_counts
        rejected = sum(v for k, v in ec.items() if k in REJECT)
        with self.lock:
            atk = list(self.attack_log[-10:])[::-1]
            launched = len(self.attack_log)
            blocked = sum(1 for a in self.attack_log if a["blocked"])
        return {"now": now, "uptime": now - self.started, "secure_port": sv.address[1],
                "devices": devices, "readings": readings[-14:][::-1],
                "accepted": sum(counts.values()), "rejected": rejected, "sessions": len(sessions),
                "events": evs, "wire": wire, "attacks": atk, "launched": launched, "blocked": blocked,
                "sim_on": self.sim_on, "sim_count": len(self.sim_ids)}


GW = None


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        b = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store"); self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY"); self.end_headers(); self.wfile.write(b)

    def _host_ok(self):               # blocks DNS-rebinding style access
        h = (self.headers.get("Host") or "").lower()
        port = GW.a.http_port
        return h in (f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}") or GW.a.host not in ("127.0.0.1", "localhost")

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, "{}")
        if self.path == "/api/state":
            self._send(200, json.dumps(GW.state()))
        elif self.path in ("/", "/index.html"):
            self._send(200, PAGE, "text/html; charset=utf-8")
        else:
            self._send(404, "{}")

    def do_POST(self):
        if not self._host_ok() or self.headers.get("X-Dashboard") != "1":     # custom header: not sendable cross-site
            return self._send(403, json.dumps({"error": "forbidden"}))
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(min(n, 4096)) or b"{}")
            p = self.path
            if p == "/api/devices":
                did = str(body.get("id", "")).strip()
                return self._send(200, json.dumps({"id": did, "key": GW.register(did), "port": GW.server.address[1]}))
            if p.startswith("/api/devices/") and p.endswith("/revoke"):
                return self._send(200, json.dumps(GW.revoke(p.split("/")[3])))
            if p.startswith("/api/devices/") and p.endswith("/restore"):
                return self._send(200, json.dumps(GW.restore(p.split("/")[3])))
            if p.startswith("/api/attack/"):
                return self._send(200, json.dumps(GW.attack(p.rsplit("/", 1)[1])))
            if p == "/api/simulator":
                GW.sim_on = not GW.sim_on
                return self._send(200, json.dumps({"sim_on": GW.sim_on}))
            self._send(404, "{}")
        except ValueError as e:
            self._send(400, json.dumps({"error": str(e)}))


PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SecurIoT Gateway</title>
<style>
:root{--bg:#f4f6fa;--card:#fff;--ink:#1c2430;--mut:#667085;--line:#e3e8ef;--pri:#1f4e79;--ok:#1b8a5a;--bad:#c0392b;--warn:#b7791f;--code:#eef2f7}
@media (prefers-color-scheme:dark){:root{--bg:#10151c;--card:#18202a;--ink:#e6ebf2;--mut:#8b97a8;--line:#273241;--pri:#6fa8dc;--ok:#3ecf8e;--bad:#ff6b5e;--warn:#f0b429;--code:#0e141b}}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.45 system-ui,Segoe UI,Roboto,sans-serif}
header{padding:12px 16px;border-bottom:1px solid var(--line);background:var(--card);display:flex;align-items:center;gap:10px 14px;flex-wrap:wrap}
h1{font-size:18px;margin:0}.sub{color:var(--mut);font-size:13px;flex:1 1 260px;min-width:0}
.live{display:inline-flex;align-items:center;gap:6px;font-size:13px;color:var(--mut)}.dot{width:9px;height:9px;border-radius:50%;background:var(--ok)}.dot.err{background:var(--bad)}
button,input{font:inherit;color:var(--ink)}
button{border:1px solid var(--line);background:var(--card);padding:9px 12px;border-radius:8px;cursor:pointer;min-height:40px}
button:hover{border-color:var(--pri)}button:disabled{opacity:.55;cursor:wait}
button.atk{border-color:var(--bad);color:var(--bad)}button.sm{padding:4px 9px;min-height:30px;font-size:13px}
input{border:1px solid var(--line);background:var(--bg);border-radius:8px;padding:9px 10px;min-height:40px;min-width:0;flex:1 1 160px}
main{max-width:1200px;margin:0 auto;padding:14px;display:grid;gap:14px;grid-template-columns:repeat(12,minmax(0,1fr))}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px;min-width:0}
.card h2{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--mut);margin:0 0 10px}
.k{grid-column:span 3}.k .n{font-size:28px;font-weight:700;line-height:1.1}.k .l{color:var(--mut);font-size:13px}
.w7{grid-column:span 7}.w5{grid-column:span 5}.w6{grid-column:span 6}.w12{grid-column:span 12}
@media(max-width:900px){.w7,.w5,.w6{grid-column:span 12}}
@media(max-width:640px){.k{grid-column:span 6}main{padding:10px;gap:10px}.card{padding:12px}}
.scroll{overflow-x:auto;-webkit-overflow-scrolling:touch}
@media(max-width:640px){
 table.stack thead{display:none}
 table.stack,table.stack tbody{display:block}
 table.stack tr{display:grid;grid-template-columns:1fr auto;grid-template-areas:"dev st" "last acc" "act act";gap:3px 10px;padding:9px 0;border-bottom:1px solid var(--line)}
 table.stack td{border:0;padding:0;white-space:normal}
 table.stack td.c-dev{grid-area:dev}table.stack td.c-st{grid-area:st;justify-self:end}
 table.stack td.c-last{grid-area:last;color:var(--mut)}table.stack td.c-acc{grid-area:acc;justify-self:end}
 table.stack td.c-acc::before{content:"accepted: ";color:var(--mut);font-size:12px}
 table.stack td.c-act{grid-area:act}
 table.flow,table.flow tbody{display:block}
 table.flow tr{display:flex;flex-wrap:wrap;gap:2px 10px;padding:7px 0;border-bottom:1px solid var(--line)}
 table.flow td{border:0;padding:0;white-space:normal}
}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:7px 6px;border-bottom:1px solid var(--line);font-size:14px;white-space:nowrap}
th{color:var(--mut);font-weight:600;font-size:12px}
.pill{display:inline-block;padding:1px 9px;border-radius:99px;font-size:12px;font-weight:600}
.on{background:color-mix(in srgb,var(--ok) 18%,transparent);color:var(--ok)}
.off{background:color-mix(in srgb,var(--bad) 18%,transparent);color:var(--bad)}
.mid{background:color-mix(in srgb,var(--warn) 18%,transparent);color:var(--warn)}
code,.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px;overflow-wrap:anywhere}
.wire{background:var(--code);border:1px solid var(--line);border-radius:8px;padding:8px;margin-bottom:6px}
.row{display:flex;flex-wrap:wrap;gap:8px}.hint{color:var(--mut);font-size:13px;margin:8px 0 0}
.ev{display:flex;gap:8px;padding:4px 0;border-bottom:1px solid var(--line);font-size:13px;align-items:baseline}
.ev time{color:var(--mut);flex:none;width:62px}.ev .m{min-width:0;overflow-wrap:anywhere}
.good{color:var(--ok)}.bad{color:var(--bad)}
.keybox{margin-top:10px;padding:10px;border:1px solid var(--warn);border-radius:8px;background:var(--code)}
.keybox b{color:var(--warn)}.err{color:var(--bad);font-size:13px;margin-top:6px}
</style></head><body>
<header><h1>SecurIoT Gateway</h1>
<span class="sub">Authenticated, encrypted and integrity-checked IoT device communication</span>
<span class="live"><span class="dot" id="dot"></span><span id="up">connecting</span></span></header>
<main>
<div class="card k"><div class="n" id="acc">0</div><div class="l">Verified readings accepted</div></div>
<div class="card k"><div class="n bad" id="rej">0</div><div class="l">Rejected messages / connections</div></div>
<div class="card k"><div class="n" id="ses">0</div><div class="l">Active sessions</div></div>
<div class="card k"><div class="n" id="blk">0 / 0</div><div class="l">Test attacks blocked / launched</div></div>

<div class="card w7"><h2>Devices</h2>
<div class="scroll"><table class="stack"><thead><tr><th>Device</th><th>Status</th><th>Last reading</th><th>Accepted</th><th></th></tr></thead><tbody id="devs"></tbody></table></div>
<div class="row" style="margin-top:12px"><input id="newid" placeholder="New device ID, e.g. boiler-7" maxlength="32" autocomplete="off">
<button id="add">Register device</button></div><div class="err" id="adderr"></div>
<div class="keybox" id="keybox" hidden></div></div>

<div class="card w5"><h2>Network tap (what an eavesdropper sees)</h2><div id="wire"></div>
<p class="hint">Traffic of the built-in simulated sensors, captured between device and gateway. Values are not readable: only ciphertext.</p></div>

<div class="card w12"><h2>Security test console</h2><div class="row">
<button class="atk" data-a="impersonate">Impersonate unregistered device</button>
<button class="atk" data-a="wrongkey">Stolen ID, wrong key</button>
<button class="atk" data-a="inject">Inject data without handshake</button>
<button class="atk" data-a="tamper">Tamper with a message in transit</button>
<button class="atk" data-a="replay">Replay a captured session</button>
<button id="sim"></button></div>
<p class="hint">These fire real attacks at the running gateway. Four wrong-key attempts lock that device ID for 10 s.</p>
<div id="atk" style="margin-top:6px"></div></div>

<div class="card w6"><h2>Verified readings stored by the gateway</h2><div class="scroll"><table class="flow"><tbody id="reads"></tbody></table></div></div>
<div class="card w6"><h2>Gateway audit log</h2><div id="ev"></div></div>
</main>
<script>
const $=id=>document.getElementById(id),tm=s=>new Date(s*1000).toLocaleTimeString([], {hour12:false});
const esc=s=>String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const post=(u,b)=>fetch(u,{method:'POST',headers:{'X-Dashboard':'1','Content-Type':'application/json'},body:JSON.stringify(b||{})}).then(async r=>{const j=await r.json();if(!r.ok)throw new Error(j.error||r.status);return j});
const dur=s=>s<90?Math.round(s)+'s':s<5400?Math.round(s/60)+' min':(s/3600).toFixed(1)+' h';
async function poll(){try{const s=await (await fetch('/api/state',{cache:'no-store'})).json();
$('dot').className='dot';$('up').textContent='live, up '+dur(s.uptime)+', port '+s.secure_port;
$('acc').textContent=s.accepted;$('rej').textContent=s.rejected;$('ses').textContent=s.sessions;$('blk').textContent=s.blocked+' / '+s.launched;
$('sim').textContent=s.sim_count?(s.sim_on?'Pause simulated sensors':'Resume simulated sensors'):'No simulated sensors';$('sim').disabled=!s.sim_count;
$('devs').innerHTML=s.devices.map(d=>{const c=d.state==='online'?'on':d.state==='offline'?'mid':'off';
const act=d.state==='revoked'?`<button class="sm" data-r="restore" data-id="${esc(d.id)}">Restore</button>`:`<button class="sm" data-r="revoke" data-id="${esc(d.id)}">Revoke</button>`;
return `<tr><td class="c-dev"><b>${esc(d.id)}</b>${d.simulated?' <span class="hint">sim</span>':''}</td><td class="c-st"><span class="pill ${c}">${d.state}</span></td><td class="c-last">${d.last?esc(d.last)+' <span class="hint">'+esc(d.sensor||'')+'</span>':'-'}</td><td class="c-acc">${d.count}</td><td class="c-act">${act}</td></tr>`}).join('')||'<tr><td colspan="5" class="hint">No devices registered yet.</td></tr>';
$('wire').innerHTML=s.wire.map(w=>`<div class="wire mono">${esc(w)}</div>`).join('')||'<span class="hint">No traffic captured yet.</span>';
$('reads').innerHTML=s.readings.map(r=>`<tr><td>${tm(r.t)}</td><td>${esc(r.device)}</td><td>#${r.seq}</td><td>${esc(r.payload.sensor)}</td><td><b>${esc(r.payload.value)} ${esc(r.payload.unit)}</b></td></tr>`).join('')||'<tr><td class="hint">No readings yet.</td></tr>';
$('ev').innerHTML=s.events.map(e=>{const ok=e.event==='session_open';return `<div class="ev"><time>${tm(e.t)}</time><span class="${ok?'good':'bad'}"><b>${e.event}</b></span><span class="m mono">${esc(e.device||'')} ${esc(e.detail||'')}</span></div>`}).join('');
$('atk').innerHTML=s.attacks.map(a=>`<div class="ev"><time>${tm(a.t)}</time><span class="${a.blocked?'good':'bad'}"><b>${a.blocked?'BLOCKED':'SUCCEEDED'}</b></span><span class="m">${esc(a.attack)} <span class="mono">(${esc(a.reason)})</span></span></div>`).join('');
}catch(e){$('dot').className='dot err';$('up').textContent='gateway unreachable'}}
document.addEventListener('click',async ev=>{const b=ev.target.closest('button');if(!b)return;
if(b.dataset.a){b.disabled=true;try{await post('/api/attack/'+b.dataset.a)}catch(e){}b.disabled=false;poll()}
else if(b.dataset.r){b.disabled=true;try{await post('/api/devices/'+encodeURIComponent(b.dataset.id)+'/'+b.dataset.r)}catch(e){alert(e.message)}poll()}
else if(b.id==='sim'){await post('/api/simulator');poll()}
else if(b.id==='add'){const id=$('newid').value.trim();$('adderr').textContent='';
 try{const r=await post('/api/devices',{id});$('newid').value='';
  $('keybox').hidden=false;$('keybox').innerHTML=`<b>Save this key now. It is shown once.</b><br>Device <code>${esc(r.id)}</code> key: <code>${esc(r.key)}</code><br><span class="hint">Run: <code>python device_client.py --id ${esc(r.id)} --key ${esc(r.key)} --port ${r.port}</code></span>`;poll()}
 catch(e){$('adderr').textContent=e.message}}});
poll();setInterval(poll,1000);
</script></body></html>"""


def main():
    global GW
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1", help="interface for both listeners (default: loopback only)")
    ap.add_argument("--http-port", type=int, default=8765)
    ap.add_argument("--secure-port", type=int, default=9000, help="port real devices connect to (0 = auto)")
    ap.add_argument("--registry", default="registry.json")
    ap.add_argument("--simulate", type=int, default=3, help="number of built-in simulated sensors (0-5)")
    a = ap.parse_args()
    a.simulate = max(0, min(5, a.simulate))
    GW = Gateway(a)
    print(f"Secure gateway : {GW.server.address[0]}:{GW.server.address[1]}  (devices connect here)")
    print(f"Dashboard      : http://{a.host}:{a.http_port}   registry file: {os.path.abspath(a.registry)}", flush=True)
    ThreadingHTTPServer((a.host, a.http_port), H).serve_forever()


if __name__ == "__main__":
    main()
