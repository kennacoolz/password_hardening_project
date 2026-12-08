"""
setup_demo_users.py

Creates a small set of demo users in BOTH stores (weak and strong), using
a mix of common/weak passwords (pulled from data/common_passwords.txt --
the same list the attack scripts use as their dictionary) and one
genuinely strong, random password. This mirrors a realistic user base:
most people reuse common passwords, a few don't.

Run this once before trying the attack scripts:
    python setup_demo_users.py
"""

import os
import secrets
import string

import strong_store
import weak_store

WORDLIST_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "common_passwords.txt")

# username -> password. Three users share the password "password" on purpose,
# to demonstrate the "no salt -> one precomputed hash catches everyone who
# reused it" point against the weak store.
DEMO_USERS = {
    "alice": "password",
    "bob": "password",
    "carol": "password",
    "dave": "sunshine",
    "erin": "dragon",
}


def random_strong_password(length=20):
    alphabet = string.ascii_letters + string.digits + string.punctuation
    return "".join(secrets.choice(alphabet) for _ in range(length))


def main():
    for username, pw in DEMO_USERS.items():
        weak_store.register_user(username, pw)
        strong_store.register_user(username, pw)
        print(f"  {username:8s} -> '{pw}'  (common/weak password, on purpose)")

    # One user with a genuinely strong, random password -- included to show
    # this resists cracking in BOTH stores. The point of salt+PBKDF2 isn't to
    # save a bad password, it's to make an attacker pay dearly for every
    # single guess against every single account, instead of getting the
    # weak passwords "for free" via a precomputed table.
    strong_pw = random_strong_password()
    weak_store.register_user("frank", strong_pw)
    strong_store.register_user("frank", strong_pw)
    print(f"  {'frank':8s} -> '{strong_pw}'  (strong random password, won't be cracked by the wordlist)")

    print(f"\nDone. Wrote {weak_store.DB_PATH}")
    print(f"      and {strong_store.DB_PATH}")
    print(f"\nWordlist used by the attack scripts: {WORDLIST_PATH}")


if __name__ == "__main__":
    main()
