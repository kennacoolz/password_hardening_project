"""
compare_timing.py

Runs both attacks back-to-back and prints a single side-by-side summary:
how long it takes to crack the whole leaked database under each scheme,
and the resulting speed ratio. This is the "measure the performance cost
of the added security" artifact for your write-up/slides.

Run (after setup_demo_users.py):
    python compare_timing.py
"""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import strong_store  # noqa: E402
import weak_store  # noqa: E402

WORDLIST_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "common_passwords.txt")


def load_wordlist():
    with open(WORDLIST_PATH) as f:
        return [line.strip() for line in f if line.strip()]


def time_weak_attack(wordlist):
    db = weak_store._load()
    start = time.perf_counter()
    precomputed = {weak_store.hash_password(pw): pw for pw in wordlist}
    cracked = {u: precomputed[h] for u, h in db.items() if h in precomputed}
    elapsed = time.perf_counter() - start
    return elapsed, len(cracked), len(db)


def time_strong_attack(wordlist):
    db = strong_store._load()
    start = time.perf_counter()
    cracked = {}
    guesses = 0
    for username, entry in db.items():
        salt = bytes.fromhex(entry["salt_hex"])
        iterations = entry.get("iterations", strong_store.ITERATIONS)
        expected = bytes.fromhex(entry["hash_hex"])
        for pw in wordlist:
            guesses += 1
            if strong_store.hash_password(pw, salt, iterations) == expected:
                cracked[username] = pw
                break
    elapsed = time.perf_counter() - start
    return elapsed, len(cracked), len(db), guesses


def main():
    wordlist = load_wordlist()

    print("Cracking weak (unsalted MD5) store...")
    weak_time, weak_cracked, weak_total = time_weak_attack(wordlist)

    print("Cracking strong (salted PBKDF2) store... (this takes longer, on purpose)")
    strong_time, strong_cracked, strong_total, guesses = time_strong_attack(wordlist)

    print("\n=== Timing comparison: unsalted MD5 vs. salted PBKDF2 (200,000 iterations) ===\n")
    print(f"Weak store:   cracked {weak_cracked}/{weak_total} accounts in {weak_time*1000:.3f} ms")
    print(f"Strong store: cracked {strong_cracked}/{strong_total} accounts in {strong_time:.3f} s "
          f"({guesses} total guesses attempted)")

    if weak_time > 0:
        ratio = strong_time / weak_time
        print(f"\nThe strong store took about {ratio:,.0f}x longer to crack the same "
              f"wordlist against the same accounts.")

    print(
        "\nWhy: the weak store lets the attacker hash the wordlist ONCE and reuse "
        "that table for every account (no salt). The strong store forces a full, "
        "slow PBKDF2 computation for every single guess against every single "
        "account individually (unique salt + 200,000 iterations each)."
    )


if __name__ == "__main__":
    main()
