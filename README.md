# SecurIoT: secure IoT device communication system

A gateway and device client that authenticate devices, encrypt every message and reject tampered or replayed
messages, with a web dashboard, attack tests and measurements.

## Requirements
Python 3.11 or newer, then:

```
pip install cryptography matplotlib
```

(`matplotlib` is only needed for `benchmark.py`.)

## Run
Open a terminal in this folder.

| Command | What it does |
|---|---|
| `python dashboard.py` | Starts the gateway (port 9000) and the web dashboard at http://127.0.0.1:8765. Register, revoke and monitor devices, view the audit log, fire test attacks. Add `--simulate 0` to use real devices only. |
| `python device_client.py --id ID --key KEY` | Connects a device to the gateway with the key issued by the dashboard. |
| `python demo.py` | Printed walk-through: what an eavesdropper sees, four attacks, the audit log. No browser needed. |
| `python -m unittest security_tests` | 10 automated tests. The last line must say `OK`. |
| `python security_tests.py` | Runs the 9 attack scenarios against the plaintext baseline and the secure system. |
| `python benchmark.py` | Measures latency, message size, cryptographic cost and throughput, and writes the charts. Takes 2 to 4 minutes. |

## Layout
- `securiot/crypto.py` HMAC-SHA256, HKDF-SHA256, AES-256-GCM
- `securiot/server.py` authentication, sessions, integrity and replay checks, lockout, audit log
- `securiot/client.py` device client
- `securiot/registry.py` device registry
- `securiot/protocol.py` message framing
- `securiot/baseline.py` insecure plaintext version used for comparison
- `securiot/proxy.py` man-in-the-middle relay used by the attack tests
- `results/` latest measurements and charts

## Scope
Research prototype: pre-shared device keys, no forward secrecy or key rotation, measured over loopback with
simulated devices. Use TLS 1.3 or DTLS where a standard protocol is available.


Note: the `results/` folder contains sample benchmark output from a previous run. Regenerate it with `python benchmark.py`.
