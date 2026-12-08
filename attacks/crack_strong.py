"""
crack_strong.py -- the same dictionary attack against the STRONG (salted
PBKDF2) store, for direct comparison against crack_weak.py.

Because every user has a different random salt, the attacker CANNOT
precompute one table and reuse it -- each user's salt must be mixed into
the hash individually, so the full PBKDF2 computation (200,000 HMAC-SHA256
rounds) has to be redone from scratch for every single guess, against every
single user, with no shortcuts. That's the direct cost compare_timing.py
measures against the weak version's near-instant precomputed lookup.

Run (after setup_demo_users.py -- this will take noticeably longer than
crack_weak.py on purpose):
    python crack_strong.py
"""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import strong_store  # noqa: E402

WORDLIST_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "common_passwords.txt")


def load_wordlist():
    with open(WORDLIST_PATH) as f:
        return [line.strip() for line in f if line.strip()]


def main():
    wordlist = load_wordlist()
    db = strong_store._load()

    print(f"Loaded {len(db)} leaked user record(s) from {strong_store.DB_PATH}")
    print(f"Loaded {len(wordlist)} candidate passwords from {WORDLIST_PATH}")
    print(f"PBKDF2 iterations per guess: {strong_store.ITERATIONS}\n")
    print("Cracking (this redoes the full PBKDF2 computation per guess, per user)...\n")

    cracked = {}
    start = time.perf_counter()
    guesses_tried = 0

    for username, entry in db.items():
        salt = bytes.fromhex(entry["salt_hex"])
        iterations = entry.get("iterations", strong_store.ITERATIONS)
        expected = bytes.fromhex(entry["hash_hex"])

        for pw in wordlist:
            guesses_tried += 1
            computed = strong_store.hash_password(pw, salt, iterations)
            if computed == expected:
                cracked[username] = pw
                break  # found it, stop trying more guesses for this user

    total_time = time.perf_counter() - start

    print("=== Results ===")
    for username in db:
        if username in cracked:
            print(f"  CRACKED  {username:8s} -> '{cracked[username]}'")
        else:
            print(f"  not found {username:8s} (not in wordlist, or wordlist exhausted)")

    print(f"\nCracked {len(cracked)}/{len(db)} accounts.")
    print(f"Total guesses attempted: {guesses_tried}")
    print(f"Total cracking time: {total_time:.2f} s")
    print(f"Average time per guess: {(total_time/guesses_tried)*1000:.2f} ms")
    print(
        "\nCompare this per-guess time against crack_weak.py's lookup time -- "
        "that difference, multiplied across every account and every possible "
        "password, is the real-world value of salting + a slow KDF."
    )


if __name__ == "__main__":
    main()
