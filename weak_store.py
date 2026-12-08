"""
weak_store.py

The intentionally-insecure baseline: passwords are hashed with plain,
unsalted MD5 before storage. This is realistic, not a strawman -- this is
exactly how several real-world breaches happened (e.g. LinkedIn 2012 stored
unsalted SHA-1; plenty of smaller sites have used unsalted MD5).

Why this is weak:
  - No salt: two users with the same password get the IDENTICAL hash. An
    attacker can hash a wordlist ONCE and check it against every user in the
    leaked database in O(1) per user, instead of re-hashing per user. This
    is what rainbow tables exploit at scale.
  - MD5 is cryptographically broken for collision resistance, but more
    importantly here, it's also just FAST -- designed for speed, not for
    slowing down brute force. Billions of guesses/second are feasible on
    commodity hardware (even more on a GPU), which is the opposite of what
    you want for password hashing specifically.

Storage format (data/users_weak.json):
    { "username": "<hex md5 digest>", ... }
"""

import hashlib
import json
import os

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "users_weak.json")


def _load():
    if os.path.exists(DB_PATH):
        with open(DB_PATH) as f:
            return json.load(f)
    return {}


def _save(db):
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with open(DB_PATH, "w") as f:
        json.dump(db, f, indent=2)


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def register_user(username: str, password: str):
    db = _load()
    db[username] = hash_password(password)
    _save(db)


def verify_user(username: str, password: str) -> bool:
    db = _load()
    if username not in db:
        return False
    return db[username] == hash_password(password)


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 3:
        print("Usage: python weak_store.py <username> <password>")
        sys.exit(1)
    register_user(sys.argv[1], sys.argv[2])
    print(f"Registered '{sys.argv[1]}' in the weak (unsalted MD5) store.")
