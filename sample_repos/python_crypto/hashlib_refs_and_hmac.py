"""Synthetic test file for hashlib value references, hmac.new, and pbkdf2_hmac."""
import hashlib
from hashlib import sha1, sha256
import hmac


# 1. Right side of assignment (line 8)
DEFAULT_HASH = hashlib.sha256

# 2. Dict value references (lines 12, 13)
HASH_METHODS = {
    "MD5": hashlib.md5,
    "SHA-1": sha1,
}

# 3. List value reference (line 17)
ALLOWED_HASHES = [sha256]


# 4. Default parameter value (line 21)
def compute_otp(secret: bytes, digest=hashlib.sha1):
    # Unresolved hmac.new digest parameter -> produces 0 findings (line 23)
    return hmac.new(secret, b"counter", digest).digest()


# 5. Call argument reference (line 28)
def pass_hash_as_arg(helper_fn, data: bytes):
    return helper_fn(data, hashlib.sha512)


# 6. hmac.new with literal digestmod (line 33)
def sign_oauth_hmac_sha1(key: bytes, base_string: bytes):
    return hmac.new(key, base_string, "sha1").digest()


# 7. hmac.new with direct hashlib reference (line 38)
def sign_hmac_sha256(key: bytes, payload: bytes):
    return hmac.new(key, payload, hashlib.sha256).digest()


# 8. hashlib.pbkdf2_hmac with literal hash_name (line 43)
def derive_key_pbkdf2(password: bytes, salt: bytes):
    return hashlib.pbkdf2_hmac("sha256", password, salt, 100000)


# 9. hashlib.pbkdf2_hmac with direct hashlib reference (line 48)
def derive_key_pbkdf2_sha1(password: bytes, salt: bytes):
    return hashlib.pbkdf2_hmac(hashlib.sha1, password, salt, 100000)


# 10. hashlib.pbkdf2_hmac with unresolved digest -> produces 0 findings (line 53)
def derive_key_dynamic(algo, password: bytes, salt: bytes):
    return hashlib.pbkdf2_hmac(algo, password, salt, 100000)
