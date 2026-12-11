"""
weak_store.py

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
