"""Synthetic test file for cryptography.hazmat symmetric ciphers and hashes."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, modes
from cryptography.hazmat.primitives.ciphers import algorithms as cipher_algos


def create_aes_128_cipher(key: bytes, iv: bytes):
    # AES-128: 16-byte key (Grover reduces security margin, quantum-reduced-margin)
    cipher = Cipher(cipher_algos.AES(key), modes.CBC(iv))
    return cipher


def create_aes_256_cipher(key: bytes, iv: bytes):
    # AES-256: 32-byte key (no known quantum risk)
    cipher = Cipher(cipher_algos.AES(key), modes.CBC(iv))
    return cipher


def create_chacha20_cipher(key: bytes, nonce: bytes):
    # ChaCha20: 256-bit symmetric stream cipher (no known quantum risk)
    algorithm = cipher_algos.ChaCha20(key, nonce)
    return Cipher(algorithm, mode=None)


def compute_md5_hash(data: bytes):
    # MD5: conventionally weak hash function
    digest = hashes.Hash(hashes.MD5())
    digest.update(data)
    return digest.finalize()


def compute_sha1_hash(data: bytes):
    # SHA-1: conventionally weak hash function
    digest = hashes.Hash(hashes.SHA1())
    digest.update(data)
    return digest.finalize()


def compute_sha256_hash(data: bytes):
    # SHA-256: modern quantum-resistant hash function
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    return digest.finalize()
