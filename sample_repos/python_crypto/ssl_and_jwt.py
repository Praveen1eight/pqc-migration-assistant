"""Synthetic test file for ssl protocols and PyJWT token operations."""
import ssl
import jwt


def configure_legacy_tls_context():
    # Deprecated TLSv1 protocol constant (classically weak)
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)


def configure_legacy_sslv23_context():
    # Deprecated SSLv23 protocol constant (classically weak)
    return ssl.SSLContext(ssl.PROTOCOL_SSLv23)


def sign_jwt_rs256(payload: dict, private_key: str):
    # PyJWT with RS256 (RSA signature, quantum-vulnerable)
    return jwt.encode(payload, private_key, algorithm="RS256")


def verify_jwt_es256(token: str, public_key: str):
    # PyJWT with ES256 (ECDSA verification, quantum-vulnerable)
    return jwt.decode(token, public_key, algorithms=["ES256"])


def sign_jwt_hs256(payload: dict, secret_key: str):
    # PyJWT with HS256 (HMAC-SHA256 symmetric MAC, no known quantum risk)
    return jwt.encode(payload, secret_key, algorithm="HS256")
