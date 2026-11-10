"""Synthetic test file for standard library hashlib operations."""
import hashlib
import hashlib as hl


def legacy_md5_hash(data: bytes):
    # hashlib.md5 default (usedforsecurity=True by default)
    return hashlib.md5(data).hexdigest()


def legacy_sha1_hash(data: bytes):
    # hashlib.sha1 (classically weak)
    return hashlib.sha1(data).hexdigest()


def standard_sha256_hash(data: bytes):
    # hashlib.sha256 (no known quantum risk)
    return hashlib.sha256(data).hexdigest()


def modern_sha3_hash(data: bytes):
    # hashlib.sha3_256 (no known quantum risk)
    return hashlib.sha3_256(data).hexdigest()


def aliased_md5_call(data: bytes):
    # aliased import hl.md5
    return hl.md5(data).hexdigest()


def non_security_md5_checksum(data: bytes):
    # hashlib.md5 with usedforsecurity=False (TRAP: must be 'potential' confidence)
    return hashlib.md5(data, usedforsecurity=False).hexdigest()
