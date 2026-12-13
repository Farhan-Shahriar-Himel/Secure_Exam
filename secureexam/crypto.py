"""Educational cryptographic primitives required by the SecureExam assignment.

RSA, Miller-Rabin, CRT and ElGamal signatures are implemented here rather than
using a high-level RSA/signature package. AES-GCM and SHA-256 use the explicitly
permitted PyCryptodome/hashlib libraries.
"""
from __future__ import annotations

import hashlib
import math
import secrets
import time
from dataclasses import dataclass
from typing import Any

# The assignment explicitly permits PyCryptodome for AES. Keep this dependency
# explicit instead of silently switching to a different cryptography library.
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
_AES_BACKEND = "pycryptodome"


def is_probable_prime(n: int, rounds: int = 32) -> bool:
    if n < 2:
        return False
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for p in small:
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    if bits < 16:
        raise ValueError("Prime size must be at least 16 bits.")
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


def generate_rsa_keypair(bits: int = 2048) -> dict[str, int]:
    if bits not in (48, 2048):
        raise ValueError("This project supports 48-bit demonstration or 2048-bit RSA keys.")
    half = bits // 2
    e = 65537
    while True:
        p, q = generate_prime(half), generate_prime(half)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) == 1:
            n = p * q
            return {"n": n, "e": e, "d": pow(e, -1, phi), "p": p, "q": q}


def rsa_encrypt_bytes(data: bytes, n: int, e: int) -> list[dict[str, Any]]:
    # The assignment specifically requires four-byte chunks for its 48-bit key.
    chunk_size = 4 if n.bit_length() <= 64 else max(1, (n.bit_length() - 1) // 8)
    blocks = []
    for offset in range(0, len(data), chunk_size):
        chunk = data[offset:offset + chunk_size]
        m = int.from_bytes(chunk, "big")
        if m >= n:
            raise ValueError("RSA plaintext block is too large for this modulus.")
        blocks.append({"c": pow(m, e, n), "length": len(chunk)})
    return blocks


def rsa_decrypt_bytes(blocks: list[dict[str, Any]], key: dict[str, int], use_crt: bool = True) -> bytes:
    n, d = key["n"], key["d"]
    output = bytearray()
    for block in blocks:
        c, length = int(block["c"]), int(block["length"])
        if use_crt and key.get("p") and key.get("q"):
            p, q = key["p"], key["q"]
            dp, dq = d % (p - 1), d % (q - 1)
            q_inv = pow(q, -1, p)
            m1, m2 = pow(c, dp, p), pow(c, dq, q)
            m = (m2 + q * ((q_inv * (m1 - m2)) % p)) % n
        else:
            m = pow(c, d, n)
        output.extend(m.to_bytes(length, "big"))
    return bytes(output)


def aes_encrypt(data: bytes, key: bytes | None = None) -> dict[str, str]:
    key = key or get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    nonce = cipher.nonce
    return {"nonce": nonce.hex(), "ciphertext": ciphertext.hex(), "tag": tag.hex(), "key": key.hex()}


def aes_decrypt(ciphertext_hex: str, nonce_hex: str, tag_hex: str, key: bytes) -> bytes:
    ciphertext, tag, nonce = bytes.fromhex(ciphertext_hex), bytes.fromhex(tag_hex), bytes.fromhex(nonce_hex)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def generate_elgamal_keypair(bits: int = 256) -> dict[str, int]:
    p = generate_prime(bits)
    g = 2
    x = secrets.randbelow(p - 2) + 1
    y = pow(g, x, p)
    return {"p": p, "g": g, "x": x, "y": y}


def elgamal_sign(message_hash_hex: str, private: dict[str, int]) -> dict[str, int]:
    p, g, x = private["p"], private["g"], private["x"]
    h = int(message_hash_hex, 16) % (p - 1)
    while True:
        k = secrets.randbelow(p - 2) + 1
        if math.gcd(k, p - 1) == 1:
            break
    r = pow(g, k, p)
    s = (pow(k, -1, p - 1) * (h - x * r)) % (p - 1)
    return {"r": r, "s": s}


def elgamal_verify(message_hash_hex: str, signature: dict[str, int], public: dict[str, int]) -> bool:
    p, g, y = public["p"], public["g"], public["y"]
    r, s = int(signature["r"]), int(signature["s"])
    if not (0 < r < p and 0 <= s < p - 1):
        return False
    h = int(message_hash_hex, 16) % (p - 1)
    return pow(g, h, p) == (pow(y, r, p) * pow(r, s, p)) % p


def factor_by_trial_division(n: int, timeout_seconds: float = 60.0) -> dict[str, Any]:
    """Assignment's intentionally naive factor-n attack, with a hard time limit."""
    started = time.monotonic()
    if n % 2 == 0:
        return {"factored": True, "p": 2, "q": n // 2, "elapsed": time.monotonic() - started}
    candidate = 3
    while candidate * candidate <= n:
        if time.monotonic() - started >= timeout_seconds:
            return {"factored": False, "elapsed": time.monotonic() - started, "timeout": True}
        if n % candidate == 0:
            return {"factored": True, "p": candidate, "q": n // candidate, "elapsed": time.monotonic() - started}
        candidate += 2
    return {"factored": False, "elapsed": time.monotonic() - started, "timeout": False}


def recover_rsa_private(n: int, e: int, p: int, q: int) -> dict[str, int]:
    phi = (p - 1) * (q - 1)
    return {"n": n, "e": e, "d": pow(e, -1, phi), "p": p, "q": q}
