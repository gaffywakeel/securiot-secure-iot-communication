"""Registry of authorised devices (device id -> pre-shared key)."""
import json
import threading

from .crypto import new_device_key


class DeviceRegistry:
    def __init__(self):
        self._keys = {}
        self._lock = threading.Lock()

    def register(self, device_id: str, key: bytes = None) -> bytes:
        key = key or new_device_key()
        with self._lock:
            self._keys[device_id] = key
        return key

    def revoke(self, device_id: str):
        with self._lock:
            self._keys.pop(device_id, None)

    def key_for(self, device_id: str):
        with self._lock:
            return self._keys.get(device_id)

    def save(self, path: str):
        with self._lock, open(path, "w") as f:
            json.dump({k: v.hex() for k, v in self._keys.items()}, f, indent=2)

    @classmethod
    def load(cls, path: str):
        r = cls()
        with open(path) as f:
            for k, v in json.load(f).items():
                r._keys[k] = bytes.fromhex(v)
        return r
