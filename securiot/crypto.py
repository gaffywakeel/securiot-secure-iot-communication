"""Cryptographic primitives: HMAC authentication, HKDF key derivation, AES-256-GCM."""
import hashlib
import hmac
import os
import struct

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

NONCE_LEN = 16
KEY_LEN = 32


def new_nonce(n: int = NONCE_LEN) -> bytes:
    return os.urandom(n)


def new_device_key() -> bytes:
    return os.urandom(KEY_LEN)


def mac(key: bytes, *parts: bytes) -> bytes:
    """HMAC-SHA256 over length-prefixed parts (prevents concatenation ambiguity)."""
    h = hmac.new(key, digestmod=hashlib.sha256)
    for p in parts:
        h.update(struct.pack(">I", len(p)))
        h.update(p)
    return h.digest()


def mac_equal(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)


def derive_session_keys(device_key: bytes, nc: bytes, ns: bytes):
    """Return (device->server key, server->device key), fresh per session."""
    def one(info: bytes) -> bytes:
        return HKDF(algorithm=SHA256(), length=KEY_LEN, salt=nc + ns, info=info).derive(device_key)
    return one(b"securiot c2s"), one(b"securiot s2c")


def _nonce(seq: int) -> bytes:
    # 96-bit GCM nonce = 32 zero bits || 64-bit counter. Unique because every session key is fresh.
    return b"\x00\x00\x00\x00" + struct.pack(">Q", seq)


def seal(key: bytes, seq: int, aad: bytes, plaintext: bytes) -> bytes:
    return AESGCM(key).encrypt(_nonce(seq), plaintext, aad)


def open_(key: bytes, seq: int, aad: bytes, ciphertext: bytes) -> bytes:
    """Raises cryptography.exceptions.InvalidTag if ciphertext/AAD was modified."""
    return AESGCM(key).decrypt(_nonce(seq), ciphertext, aad)
