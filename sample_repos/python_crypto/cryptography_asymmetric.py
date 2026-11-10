"""Synthetic test file for cryptography.hazmat asymmetric operations."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import (
    dh,
    ec,
    ed25519,
    padding,
    x25519,
)
from cryptography.hazmat.primitives.asymmetric import rsa as asymmetric_rsa


def generate_rsa_key():
    # Line 15: RSA key generation
    return asymmetric_rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )


def sign_with_rsa(private_key, data: bytes):
    # Line 23: RSA signature
    return private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def generate_ecc_key():
    # Line 34: EC / ECC key generation
    return ec.generate_private_key(ec.SECP256R1())


def ecdh_key_agreement(private_key, peer_public_key):
    # Line 39: ECDH key exchange
    return private_key.exchange(ec.ECDH(), peer_public_key)


def ecdsa_sign(private_key, data: bytes):
    # Line 44: ECDSA signature
    return private_key.sign(data, ec.ECDSA(hashes.SHA256()))


def generate_dh_parameters_and_key():
    parameters = dh.generate_parameters(generator=2, key_size=2048)
    # Line 50: DH key generation
    return parameters.generate_private_key()


def dh_key_agreement(dh_private_key, peer_public_key):
    # Line 55: DH key exchange
    return dh_private_key.exchange(peer_public_key)


def ed25519_operations(data: bytes):
    # Line 60: Ed25519 keygen
    key = ed25519.Ed25519PrivateKey.generate()
    # Line 62: Ed25519 sign
    signature = key.sign(data)
    return key, signature


def x25519_operations(peer_public_key):
    # Line 68: X25519 keygen
    key = x25519.X25519PrivateKey.generate()
    # Line 70: X25519 key exchange
    shared_key = key.exchange(peer_public_key)
    return shared_key
