"""Module 1: generate and load an RSA-2048 firmware-signing key pair.

The private key is written as an encrypted PKCS#8 PEM file. The passphrase
is stored in keys/passphrase.txt so the lab can run non-interactively.
The bootloader never reads the private key; it trusts only the public key.
"""

import os
import secrets

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from src.paths import (
    PASSPHRASE_PATH,
    PRIVATE_KEY_PATH,
    PUBLIC_KEY_PATH,
    SIGNATURE_HASH_PATH,
    SIGNATURE_PATH,
    display_path,
    ensure_directories,
)

KEY_SIZE = 2048
PUBLIC_EXPONENT = 65537


def load_or_create_passphrase() -> bytes:
    """Return the lab passphrase, creating it the first time keys are made."""
    ensure_directories()
    if PASSPHRASE_PATH.is_file():
        secret = PASSPHRASE_PATH.read_bytes().strip()
        if secret:
            return secret
    secret = secrets.token_urlsafe(24).encode("ascii")
    PASSPHRASE_PATH.write_bytes(secret + b"\n")
    _restrict_permissions(PASSPHRASE_PATH)
    return secret


def read_passphrase() -> bytes:
    """Read the existing passphrase used to decrypt the private key."""
    if not PASSPHRASE_PATH.is_file():
        raise FileNotFoundError(
            f"Passphrase file not found: {display_path(PASSPHRASE_PATH)}. "
            "Generate keys first."
        )
    secret = PASSPHRASE_PATH.read_bytes().strip()
    if not secret:
        raise ValueError("Passphrase file is empty.")
    return secret


def generate_key_pair() -> tuple[RSAPrivateKey, RSAPublicKey]:
    """Generate an RSA-2048 key pair and store both keys in PEM files.

    A new private key invalidates any signature made by the previous key,
    so an existing firmware signature is removed.
    """
    ensure_directories()
    passphrase = load_or_create_passphrase()
    private_key = rsa.generate_private_key(
        public_exponent=PUBLIC_EXPONENT,
        key_size=KEY_SIZE,
    )
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    PRIVATE_KEY_PATH.write_bytes(private_pem)
    PUBLIC_KEY_PATH.write_bytes(public_pem)
    _restrict_permissions(PRIVATE_KEY_PATH)
    _invalidate_signature()
    return private_key, public_key


def load_private_key(path=PRIVATE_KEY_PATH) -> RSAPrivateKey:
    """Load the encrypted firmware-signing private key."""
    passphrase = read_passphrase()
    key = serialization.load_pem_private_key(path.read_bytes(), password=passphrase)
    if not isinstance(key, RSAPrivateKey):
        raise TypeError("PEM file does not contain an RSA private key.")
    return key


def load_public_key(path=PUBLIC_KEY_PATH) -> RSAPublicKey:
    """Load an RSA public key from a PEM file."""
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, RSAPublicKey):
        raise TypeError("PEM file does not contain an RSA public key.")
    return key


def generate_untrusted_public_key(path=None) -> None:
    """Write a second public key that is not the device Root of Trust.

    The matching private key is discarded. It is only used to show that a
    valid-looking key from a different owner cannot authorize firmware.
    """
    from src.paths import UNTRUSTED_PUBLIC_KEY_PATH

    ensure_directories()
    destination = UNTRUSTED_PUBLIC_KEY_PATH if path is None else path
    ephemeral = rsa.generate_private_key(
        public_exponent=PUBLIC_EXPONENT,
        key_size=KEY_SIZE,
    )
    public_pem = ephemeral.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    destination.write_bytes(public_pem)
    del ephemeral


def _invalidate_signature() -> None:
    for path in (SIGNATURE_PATH, SIGNATURE_HASH_PATH):
        if path.is_file():
            path.unlink()


def _restrict_permissions(path) -> None:
    """Best-effort owner-only permission. Windows may only honor the read-only bit."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        return


def main() -> None:
    generate_key_pair()
    print("RSA-2048 key pair generated.")
    print(f"Public key:  {display_path(PUBLIC_KEY_PATH)}")
    print(f"Private key: {display_path(PRIVATE_KEY_PATH)} (encrypted PKCS#8 PEM)")
    print(f"Passphrase:  {display_path(PASSPHRASE_PATH)}")


if __name__ == "__main__":
    main()
