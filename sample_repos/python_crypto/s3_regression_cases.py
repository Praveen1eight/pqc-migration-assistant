"""
S3 regression cases for Python crypto AST adapter.
"""

import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HASH_TUPLE = (hashlib.sha256,)
HASH_SET = {hashlib.sha384}


def decrypt_aes_gcm(key: bytes, iv: bytes, tag: bytes, ciphertext: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag))
    decryptor = cipher.decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()
