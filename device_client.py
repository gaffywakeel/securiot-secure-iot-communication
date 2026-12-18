"""Reference device client: connects to the SecurIoT gateway and sends readings.

Example:  python device_client.py --id boiler-7 --key <64 hex chars from the dashboard> --port 9000
Replace read_sensor() with a real sensor read to use it on an actual device.
"""
import argparse
import random
import time

from securiot.client import AuthError, SecureDevice


def read_sensor():
    return {"sensor": "temperature", "value": round(20 + random.uniform(-2, 2), 2), "unit": "C"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--id", required=True)
    ap.add_argument("--key", required=True, help="256-bit device key, hex")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--interval", type=float, default=2.0)
    ap.add_argument("--count", type=int, default=0, help="stop after N readings (0 = run forever)")
    a = ap.parse_args()
    key = bytes.fromhex(a.key)
    sent = 0
    while True:
        try:
            dev = SecureDevice(a.id, key, (a.host, a.port)).connect()
            print(f"[{a.id}] authenticated", flush=True)
            while True:
                r = read_sensor()
                ack = dev.send(r)
                sent += 1
                print(f"[{a.id}] sent {r['value']} {r['unit']} -> {ack}", flush=True)
                if a.count and sent >= a.count:
                    dev.close()
                    return
                time.sleep(a.interval)
        except AuthError as e:
            print(f"[{a.id}] rejected by gateway: {e}; retrying in 5 s", flush=True)
            time.sleep(5)
        except (ConnectionError, OSError) as e:
            print(f"[{a.id}] connection problem: {e}; retrying in 3 s", flush=True)
            time.sleep(3)


if __name__ == "__main__":
    main()
