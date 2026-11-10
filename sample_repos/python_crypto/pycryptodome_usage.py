"""Synthetic test file for PyCryptodome (Crypto) operations."""
from Crypto.Cipher import AES, DES3
from Crypto.PublicKey import RSA
from Crypto.PublicKey import RSA as pycrypto_rsa


def generate_pycryptodome_rsa():
    # Crypto.PublicKey.RSA.generate (quantum-vulnerable keygen)
    return RSA.generate(2048)


def generate_aliased_pycrypto_rsa():
    # aliased import pycrypto_rsa.generate (quantum-vulnerable keygen)
    return pycrypto_rsa.generate(3072)


def encrypt_with_pycrypto_aes(key: bytes):
    # Crypto.Cipher.AES.new (symmetric encryption)
    return AES.new(key, AES.MODE_GCM)


def encrypt_with_pycrypto_des3(key: bytes):
    # Crypto.Cipher.DES3.new (conventionally weak 3DES encryption)
    return DES3.new(key, DES3.MODE_ECB)
