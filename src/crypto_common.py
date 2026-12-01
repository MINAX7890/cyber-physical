"""Shared SHA-256 and RSA-PSS parameters for signing and verification.

Signing and the bootloader must use the same padding. These helpers keep
that choice in one place:

- digest: SHA-256
- signature scheme: RSASSA-PSS
- mask generation: MGF1 with SHA-256
- salt length: 32 bytes (the SHA-256 digest length)
"""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, utils


def sha256_digest(data: bytes) -> bytes:
    """Return the raw SHA-256 digest of data."""
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    return digest.finalize()


def pss_padding() -> padding.PSS:
    """RSA-PSS padding with an explicit 32-byte salt."""
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.DIGEST_LENGTH,
    )


def prehashed_sha256() -> utils.Prehashed:
    """Tell RSA-PSS that the input is already a SHA-256 digest."""
    return utils.Prehashed(hashes.SHA256())
