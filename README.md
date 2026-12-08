# Password Storage: Attack and Hardening
Cryptography / Network Security course project

No hardware, no network setup, no external packages -- everything here uses
only Python's standard library (`hashlib`, `hmac`, `os`, `json`, `secrets`).

## The idea

Two ways of storing passwords, and an attack that treats them very differently:

- **`weak_store.py`** -- the insecure baseline. Passwords are hashed with
  plain, unsalted MD5 before storage. This mirrors real breaches (e.g.
  LinkedIn 2012 stored unsalted SHA-1).
- **`strong_store.py`** -- the hardened version. Each password gets a
  unique random salt and is run through PBKDF2-HMAC-SHA256 with 200,000
  iterations before storage.
- **`attacks/crack_weak.py`** -- a dictionary attack that hashes a wordlist
  of common passwords *once*, then checks that single precomputed table
  against every leaked hash. Works because there's no salt.
- **`attacks/crack_strong.py`** -- the *same* dictionary attack against the
  strong store. Because every user has a unique salt, the attacker can't
  reuse any precomputed work -- the full (slow) hash has to be recomputed
  for every guess, against every user, individually.
- **`compare_timing.py`** -- runs both attacks back to back and reports the
  speed difference as one headline number.

## Why this demonstrates real security concepts

- **Salting defeats precomputation.** Without a salt, two users with the
  same password get identical hashes, so an attacker's work is shared
  across the whole leaked database (and across every database that reused
  that password). A unique salt per user removes that shortcut entirely.
- **A slow KDF defeats brute force at scale.** MD5 is *fast* -- that's a
  problem for password hashing specifically, because fast is also what an
  attacker wants. PBKDF2 with a high iteration count deliberately makes
  each guess expensive. A legitimate login still only pays that cost once;
  an attacker pays it on every single guess.
- **Hardening isn't a substitute for a strong password.** Notice `frank`
  in the demo data has a long random password and isn't cracked by the
  wordlist in *either* store -- the salted/slow scheme protects weak
  passwords from cheap large-scale attacks, it doesn't make a weak
  password itself unguessable if targeted directly (e.g. a longer,
  targeted attack, or the user's password appearing in a bigger wordlist).

## Running it

```
python setup_demo_users.py      # creates 6 demo users in both stores
python attacks/crack_weak.py    # near-instant: no salt, one precomputed table
python attacks/crack_strong.py  # takes a couple seconds: must redo PBKDF2 per guess per user
python compare_timing.py        # runs both, prints the speed ratio
```

Demo accounts (`alice`, `bob`, `carol` deliberately share the password
`"password"` to show the precomputed-table effect hit all three at once in
the weak store):

| user | password | cracked in wordlist? |
|---|---|---|
| alice, bob, carol | `password` | yes |
| dave | `sunshine` | yes |
| erin | `dragon` | yes |
| frank | random 20-char string | no (in either store) |

## Extending it (if you have time left)

- Swap in `bcrypt` or `scrypt` (memory-hard, resists GPU acceleration even
  more than PBKDF2) and compare all three.
- Measure cracking time as a function of PBKDF2 iteration count
  (10k/50k/100k/200k/500k) and plot the curve for your slides.
- Add a login-attempt lockout (N wrong attempts -> cooldown), mirroring
  the account-lockout concept from standard authentication hardening.
