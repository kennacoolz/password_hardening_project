"""
setup_demo_users.py

Creates a larger, more realistic demo "leak": ~30 users in BOTH stores
(weak and strong). Passwords are assigned with a Zipf-like skew toward the
top of the wordlist -- a small number of common passwords get reused by
many accounts, exactly like a real breach -- plus a handful of users with
genuinely strong, random passwords that resist the dictionary entirely.

Run this once before trying the attack scripts:
    python setup_demo_users.py

(Re-running regenerates everything with the same seeded randomness, so
results are reproducible across runs/demos.)
"""

import os
import random
import secrets
import string

import strong_store
import weak_store

WORDLIST_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "common_passwords.txt")

FIRST_NAMES = [
    "alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy",
    "mallory", "niaj", "olivia", "peggy", "quentin", "rupert", "sybil", "trent", "uma", "victor",
    "wendy", "xavier", "yvonne", "zara", "oscar", "paul", "nina", "liam", "mia", "noah",
]

NUM_STRONG_PASSWORD_USERS = 4  # these should never get cracked by the wordlist
RANDOM_SEED = 42  # fixed so demo output is reproducible across runs


def load_wordlist():
    with open(WORDLIST_PATH) as f:
        return [line.strip() for line in f if line.strip()]


def random_strong_password(length=20):
    alphabet = string.ascii_letters + string.digits + string.punctuation
    return "".join(secrets.choice(alphabet) for _ in range(length))


def assign_passwords(usernames, wordlist, rng):
    """Zipf-like weighting: earlier (more 'common') wordlist entries are
    picked far more often, so a handful of passwords end up reused across
    many accounts -- the realistic pattern an actual leak shows."""
    weights = [1.0 / (i + 1) for i in range(len(wordlist))]
    strong_users = set(rng.sample(usernames, NUM_STRONG_PASSWORD_USERS))

    assignments = {}
    for username in usernames:
        if username in strong_users:
            assignments[username] = random_strong_password()
        else:
            assignments[username] = rng.choices(wordlist, weights=weights, k=1)[0]
    return assignments, strong_users


def main():
    rng = random.Random(RANDOM_SEED)
    wordlist = load_wordlist()
    assignments, strong_users = assign_passwords(FIRST_NAMES, wordlist, rng)

    # Reset both stores so re-running this script gives a clean, reproducible leak.
    for path in (weak_store.DB_PATH, strong_store.DB_PATH):
        if os.path.exists(path):
            os.remove(path)

    password_counts = {}
    for username, pw in assignments.items():
        weak_store.register_user(username, pw)
        strong_store.register_user(username, pw)
        password_counts[pw] = password_counts.get(pw, 0) + 1

    print(f"Registered {len(assignments)} users in both stores.\n")

    # Show the reuse pattern -- this is the headline point of a bigger dataset.
    shared = {pw: count for pw, count in password_counts.items() if count > 1}
    if shared:
        print("Passwords reused across multiple accounts (identical hash in the weak store):")
        for pw, count in sorted(shared.items(), key=lambda kv: -kv[1]):
            users_with_pw = [u for u, p in assignments.items() if p == pw]
            print(f"  '{pw}' used by {count} accounts: {', '.join(users_with_pw)}")
    print(f"\n{len(strong_users)} accounts given a strong random password (won't be cracked): "
          f"{', '.join(sorted(strong_users))}")

    print(f"\nWrote {weak_store.DB_PATH}")
    print(f"      {strong_store.DB_PATH}")
    print(f"Wordlist used by the attack scripts: {WORDLIST_PATH} ({len(wordlist)} entries)")


if __name__ == "__main__":
    main()