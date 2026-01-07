# deterministic_password_generator.py
# Requires only Python stdlib
from __future__ import annotations
import hashlib
import unicodedata
import string

def generate_password(site: str, username: str, key1: str, key2: str) -> str:
    """
    Deterministic password derived from (site, username, key1, key2).
    - No external secrets.
    - Output length: 16 characters (conservative, widely accepted).
    - Includes at least one uppercase, lowercase, digit and symbol (deterministically).
    """
    # --- Parameters (internal, not additional user keys) ---
    OUT_LEN = 16
    # iteration count chosen for client-side KDF cost; adjust upward for more CPU cost
    ITERATIONS = 200_000
    DKLEN = 64  # derived key length in bytes

    # --- Normalize inputs deterministically ---
    # use Unicode NFC and trim whitespace only (keeps user-provided case if any)
    site_n = unicodedata.normalize("NFC", site.strip())
    user_n = unicodedata.normalize("NFC", username.strip())
    # keys: accept digits or strings; normalize but DO NOT pad/expand them
    k1_n = str(key1).strip()
    k2_n = str(key2).strip()

    # --- Compose KDF inputs ---
    # password input to PBKDF2 is the numeric keys joined (attacker knows these are the only secrets)
    kdf_password = (k1_n + ":" + k2_n).encode("utf-8")
    # salt is site + '|' + username (keeps per-site and per-account uniqueness)
    salt = (site_n + "|" + user_n).encode("utf-8")

    # --- Derive bytes with PBKDF2-HMAC-SHA256 ---
    dk = hashlib.pbkdf2_hmac("sha256", kdf_password, salt, ITERATIONS, dklen=DKLEN)

    # --- Map derived bytes into a safe, widely accepted charset ---
    # conservative charset: ascii letters + digits + a small set of common symbols
    symbols = "!@#$%&*()-_+="  # deliberately conservative
    charset = string.ascii_lowercase + string.ascii_uppercase + string.digits + symbols
    m = len(charset)

    # build base password deterministically from dk bytes
    pw_chars = []
    for i in range(OUT_LEN):
        idx = dk[i] % m
        pw_chars.append(charset[idx])

    # --- Ensure presence of each character class (deterministically) ---
    # classes: lowercase, uppercase, digit, symbol
    has_lower = any(c.islower() for c in pw_chars)
    has_upper = any(c.isupper() for c in pw_chars)
    has_digit = any(c.isdigit() for c in pw_chars)
    has_symbol = any(c in symbols for c in pw_chars)

    # use further bytes from dk to deterministically replace positions if needed
    di = OUT_LEN  # next index into dk
    def deterministic_replace(pos: int, pool: str):
        nonlocal di
        pw_chars[pos] = pool[dk[di % DKLEN] % len(pool)]
        di += 1

    # replace fixed positions if a class is missing (positions chosen deterministically)
    if not has_lower:
        deterministic_replace(0, string.ascii_lowercase)
    if not has_upper:
        deterministic_replace(1, string.ascii_uppercase)
    if not has_digit:
        deterministic_replace(2, string.digits)
    if not has_symbol:
        deterministic_replace(3, symbols)

    return "".join(pw_chars)


# Example usage:
if __name__ == "__main__":
    site = input("Site name: ")
    username = input("Account username: ")
    key1 = input("Numeral key1 (min 2 digits recommended): ")
    key2 = input("Numeral key2 (min 2 digits recommended): ")
    print("Generated password:", generate_password(site, username, key1, key2))
