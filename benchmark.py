"""Performance evaluation: secure system vs plaintext baseline (loopback, single machine).

Run: python benchmark.py   -> results/benchmark.json + results/*.png
"""
import json
import os
import platform
import statistics as st
import threading
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from securiot import crypto
from securiot.baseline import BaselineDevice, BaselineServer
from securiot.client import SecureDevice
from securiot.registry import DeviceRegistry
from securiot.server import SecureServer

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
READING = {"sensor": "temp", "value": 23.71, "unit": "C", "ts": 1760000000}
RUNS = 5


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def env():
    reg = DeviceRegistry()
    keys = {f"node-{i:02d}": reg.register(f"node-{i:02d}") for i in range(60)}
    return reg, keys, SecureServer(reg).start(), BaselineServer().start()


def handshake_latency(srv, keys, n=200):
    xs = []
    for _ in range(n):
        t = time.perf_counter()
        d = SecureDevice("node-00", keys["node-00"], srv.address).connect()
        xs.append((time.perf_counter() - t) * 1000)
        d.close()
    # baseline "connect" is just TCP connect
    return xs


def tcp_connect_latency(addr, n=200):
    xs = []
    for _ in range(n):
        t = time.perf_counter()
        d = BaselineDevice("node-00", addr).connect()
        xs.append((time.perf_counter() - t) * 1000)
        d.close()
    return xs


def message_rtt(dev, n=2000):
    for _ in range(50):
        dev.send(READING)
    xs = []
    for _ in range(n):
        t = time.perf_counter()
        dev.send(READING)
        xs.append((time.perf_counter() - t) * 1000)
    return xs


def crypto_micro(sizes=(32, 128, 512, 1024, 4096), n=3000):
    key = crypto.new_device_key()
    rows = []
    for s in sizes:
        pt = os.urandom(s)
        t = time.perf_counter()
        for i in range(1, n + 1):
            crypto.seal(key, i, b"aad", pt)
        enc = (time.perf_counter() - t) / n * 1e6
        t = time.perf_counter()
        for i in range(1, n + 1):
            crypto.open_(key, i, b"aad", crypto.seal(key, i, b"aad", pt))
        dec = ((time.perf_counter() - t) / n * 1e6) - enc
        rows.append({"payload_bytes": s, "encrypt_us": enc, "decrypt_us": dec})
    t = time.perf_counter()
    for _ in range(n):
        crypto.mac(key, b"C", b"node-00", os.urandom(16), os.urandom(16))
    mac_us = (time.perf_counter() - t) / n * 1e6
    return rows, mac_us


def wire_overhead(srv, keys, bsrv, sizes=(16, 64, 256, 1024)):
    rows = []
    for s in sizes:
        payload = {"d": "x" * s}
        sd = SecureDevice("node-00", keys["node-00"], srv.address).connect()
        before = sd.bytes_sent
        sd.send(payload)
        sec = sd.bytes_sent - before
        sd.close()
        bd = BaselineDevice("node-00", bsrv.address).connect()
        bd.send(payload)
        base = bd.bytes_sent
        bd.close()
        rows.append({"app_payload_chars": s, "baseline_bytes": base, "secure_bytes": sec})
    return rows


def concurrent(make_dev, k, per_dev=100):
    devs = [make_dev(i) for i in range(k)]
    barrier = threading.Barrier(k + 1)
    def run(d):
        barrier.wait()
        for _ in range(per_dev):
            d.send(READING)
    ts = [threading.Thread(target=run, args=(d,)) for d in devs]
    for t in ts:
        t.start()
    barrier.wait()
    t0 = time.perf_counter()
    for t in ts:
        t.join()
    dt = time.perf_counter() - t0
    for d in devs:
        d.close()
    return k * per_dev / dt


def main():
    os.makedirs(OUT, exist_ok=True)
    reg, keys, srv, bsrv = env()
    res = {"platform": platform.platform(), "python": platform.python_version(), "runs": RUNS}

    hs = handshake_latency(srv, keys)
    tc = tcp_connect_latency(bsrv.address)
    res["handshake_ms"] = {"secure_mean": st.mean(hs), "secure_p95": pct(hs, 95),
                           "baseline_mean": st.mean(tc), "baseline_p95": pct(tc, 95)}

    sd = SecureDevice("node-00", keys["node-00"], srv.address).connect()
    bd = BaselineDevice("node-00", bsrv.address).connect()
    s_rtt, b_rtt = message_rtt(sd), message_rtt(bd)
    sd.close(); bd.close()
    res["message_rtt_ms"] = {"secure_mean": st.mean(s_rtt), "secure_p95": pct(s_rtt, 95),
                             "baseline_mean": st.mean(b_rtt), "baseline_p95": pct(b_rtt, 95),
                             "overhead_ms": st.mean(s_rtt) - st.mean(b_rtt)}

    res["crypto_micro"], res["hmac_us"] = crypto_micro()
    res["wire_overhead"] = wire_overhead(srv, keys, bsrv)

    levels = [1, 5, 10, 25, 50]
    tp = {"devices": levels, "secure": [], "baseline": [], "secure_sd": [], "baseline_sd": []}
    for k in levels:
        s_runs, b_runs = [], []
        for _ in range(RUNS):
            s_runs.append(concurrent(lambda i: SecureDevice(f"node-{i:02d}", keys[f"node-{i:02d}"], srv.address).connect(), k))
            b_runs.append(concurrent(lambda i: BaselineDevice(f"node-{i:02d}", bsrv.address).connect(), k))
        tp["secure"].append(st.mean(s_runs)); tp["secure_sd"].append(st.pstdev(s_runs))
        tp["baseline"].append(st.mean(b_runs)); tp["baseline_sd"].append(st.pstdev(b_runs))
    res["throughput_msgs_per_s"] = tp
    srv.stop(); bsrv.stop()

    with open(os.path.join(OUT, "benchmark.json"), "w") as f:
        json.dump(res, f, indent=2)

    # ---- figures
    C1, C2 = "#1f4e79", "#c0504d"
    fig, ax = plt.subplots(figsize=(6, 3.6))
    ax.bar(["Baseline\n(plaintext)", "Secure\n(AES-GCM)"],
           [res["message_rtt_ms"]["baseline_mean"], res["message_rtt_ms"]["secure_mean"]], color=[C2, C1], yerr=None)
    ax.set_ylabel("Mean round-trip per message (ms)"); ax.set_title("Per-message latency")
    for i, v in enumerate([res["message_rtt_ms"]["baseline_mean"], res["message_rtt_ms"]["secure_mean"]]):
        ax.text(i, v, f"{v:.3f}", ha="center", va="bottom")
    fig.tight_layout(); fig.savefig(os.path.join(OUT, "latency.png"), dpi=200); plt.close(fig)

    fig, ax = plt.subplots(figsize=(6, 3.6))
    ax.errorbar(levels, tp["baseline"], yerr=tp["baseline_sd"], marker="o", color=C2, label="Baseline (plaintext)", capsize=3)
    ax.errorbar(levels, tp["secure"], yerr=tp["secure_sd"], marker="s", color=C1, label="Secure system", capsize=3)
    ax.set_xlabel("Concurrent devices"); ax.set_ylabel("Messages per second")
    ax.set_title("Throughput vs. number of devices"); ax.legend(); ax.grid(alpha=.3)
    fig.tight_layout(); fig.savefig(os.path.join(OUT, "throughput.png"), dpi=200); plt.close(fig)

    fig, ax = plt.subplots(figsize=(6, 3.6))
    x = range(len(res["wire_overhead"]))
    w = 0.38
    ax.bar([i - w / 2 for i in x], [r["baseline_bytes"] for r in res["wire_overhead"]], w, color=C2, label="Baseline")
    ax.bar([i + w / 2 for i in x], [r["secure_bytes"] for r in res["wire_overhead"]], w, color=C1, label="Secure")
    ax.set_xticks(list(x)); ax.set_xticklabels([str(r["app_payload_chars"]) for r in res["wire_overhead"]])
    ax.set_xlabel("Application payload size (characters)"); ax.set_ylabel("Bytes on the wire per message")
    ax.set_title("Wire overhead"); ax.legend()
    fig.tight_layout(); fig.savefig(os.path.join(OUT, "overhead.png"), dpi=200); plt.close(fig)

    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
