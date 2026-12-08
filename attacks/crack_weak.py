"""
crack_weak.py -- dictionary attack against the WEAK (unsalted MD5) store.

Demonstrates the real cost of having no salt: this script hashes the ENTIRE
wordlist with MD5 exactly ONCE, builds a dictionary {hash: password}, and
then checks every leaked user hash against that single precomputed table in
O(1) per user. This is precisely what a rainbow table / precomputed hash
table attack does, and it's only possible because there's no per-user salt
to make each hash unique.

Run (after setup_demo_users.py):
    python crack_weak.py
"""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import weak_store  # noqa: E402

WORDLIST_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "common_passwords.txt")


def load_wordlist():
    with open(WORDLIST_PATH) as f:
        return [line.strip() for line in f if line.strip()]


def main():
    wordlist = load_wordlist()
    db = weak_store._load()

    print(f"Loaded {len(db)} leaked user hash(es) from {weak_store.DB_PATH}")
    print(f"Loaded {len(wordlist)} candidate passwords from {WORDLIST_PATH}\n")

    # --- The attack's key step: precompute ONCE, reuse for every user. ---
    start = time.perf_counter()
    precomputed = {weak_store.hash_password(pw): pw for pw in wordlist}
    precompute_time = time.perf_counter() - start

    start = time.perf_counter()
    cracked = {}
    for username, stored_hash in db.items():
        if stored_hash in precomputed:
            cracked[username] = precomputed[stored_hash]
    lookup_time = time.perf_counter() - start

    print("=== Results ===")
    for username, stored_hash in db.items():
        if username in cracked:
            print(f"  CRACKED  {username:8s} -> '{cracked[username]}'")
        else:
            print(f"  not found {username:8s} (not in wordlist)")

    print(f"\nCracked {len(cracked)}/{len(db)} accounts.")
    print(f"Precompute time (hash the whole wordlist once): {precompute_time*1000:.2f} ms")
    print(f"Lookup time (check it against every leaked hash): {lookup_time*1000:.4f} ms")
    print(
        "\nNote the lookup time: once the table is built, cracking EVERY account "
        "in the leak costs almost nothing extra, no matter how many accounts "
        "there are -- that's the direct consequence of having no per-user salt."
    )


if __name__ == "__main__":
    main()
