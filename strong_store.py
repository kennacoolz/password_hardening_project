"""
strong_store.py

The hardened version: passwords are stored as PBKDF2-HMAC-SHA256 with a
unique random salt per user and a high iteration count.

Why this is stronger, directly contrasted with weak_store.py:
  - Unique salt per user: even if two users pick the same password, their
    stored hashes are different. An attacker can no longer hash a wordlist
    once and check it against the whole database -- they must redo the full
    hashing work for every single user, individually.
  - High iteration count (PBKDF2 "stretching"): each guess costs
    ITERATIONS rounds of HMAC-SHA256 instead of one fast MD5 call. This is
    deliberate -- it doesn't make a single login check noticeably slower
    for a legitimate user (a fraction of a second), but it makes brute
    force dramatically more expensive at scale, since the attacker pays
    that same cost on every single guess, for every single user.

This combination (salt + slow KDF) is the standard real-world fix for
exactly the weakness demonstrated in weak_store.py.

Storage format (data/users_strong.json):
    { "username": {"salt_hex": "...", "hash_hex": "..."}, ... }
"""

import hashlib
import json
import os

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "users_strong.json")
ITERATIONS = 200_000  # deliberately expensive; tune down only if your machine is very slow


def _load():
    if os.path.exists(DB_PATH):
        with open(DB_PATH) as f:
            return json.load(f)
    return {}


def _save(db):
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with open(DB_PATH, "w") as f:
        json.dump(db, f, indent=2)


def hash_password(password: str, salt: bytes, iterations: int = ITERATIONS) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)


def register_user(username: str, password: str):
    db = _load()
    salt = os.urandom(16)
    digest = hash_password(password, salt)
    db[username] = {"salt_hex": salt.hex(), "hash_hex": digest.hex(), "iterations": ITERATIONS}
    _save(db)


def verify_user(username: str, password: str) -> bool:
    db = _load()
    if username not in db:
        return False
    entry = db[username]
    salt = bytes.fromhex(entry["salt_hex"])
    iterations = entry.get("iterations", ITERATIONS)
    expected = bytes.fromhex(entry["hash_hex"])
    computed = hash_password(password, salt, iterations)
    # Constant-time comparison so a timing side-channel can't leak how many
    # bytes matched -- the same principle as the HMAC comparisons in a
    # network-auth context, applied here to password verification.
    import hmac as _hmac
    return _hmac.compare_digest(expected, computed)


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 3:
        print("Usage: python strong_store.py <username> <password>")
        sys.exit(1)
    register_user(sys.argv[1], sys.argv[2])
    print(f"Registered '{sys.argv[1]}' in the strong (salted PBKDF2) store.")
