"""Module 2: build a mock firmware image, hash it, and sign that hash.

The image is not executable machine code. It has a fixed 64-byte header and
a deterministic payload so the SHA-256 digest is stable across runs.
"""

import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from src.crypto_common import prehashed_sha256, pss_padding, sha256_digest
from src.keygen import load_private_key
from src.paths import (
    FIRMWARE_PATH,
    SIGNATURE_HASH_PATH,
    SIGNATURE_PATH,
    display_path,
    ensure_directories,
)

MAGIC = b"FWIMG"
HEADER_LENGTH = 64
NAME_FIELD_LENGTH = 32
IMAGE_NAME = b"demo-boot-fw"
VERSION = (1, 0, 0)


@dataclass(frozen=True)
class FirmwareInfo:
    """Fields shown after a successful boot."""

    name: str
    version: str
    payload_length: int
    image_length: int
    sha256: str


def build_mock_firmware() -> bytes:
    """Create a realistic mock firmware image with a header and payload."""
    payload = _payload()
    name = IMAGE_NAME.ljust(NAME_FIELD_LENGTH, b"\x00")
    if len(name) != NAME_FIELD_LENGTH:
        raise ValueError("Firmware name does not fit in the header.")
    header = (
        MAGIC
        + bytes(VERSION)
        + struct.pack(">I", len(payload))
        + name
        + bytes(HEADER_LENGTH - 5 - 3 - 4 - NAME_FIELD_LENGTH)
    )
    if len(header) != HEADER_LENGTH:
        raise RuntimeError(f"Header length is {len(header)}, expected {HEADER_LENGTH}.")
    return header + payload


def write_firmware(path=FIRMWARE_PATH, image: bytes | None = None) -> bytes:
    """Write firmware to disk and drop any signature of a previous image."""
    ensure_directories()
    data = build_mock_firmware() if image is None else image
    path.write_bytes(data)
    if path == FIRMWARE_PATH:
        for stale in (SIGNATURE_PATH, SIGNATURE_HASH_PATH):
            if stale.is_file():
                stale.unlink()
    return data


def parse_firmware(image: bytes) -> FirmwareInfo:
    """Read the mock header. Raises ValueError if the image is too short or foreign."""
    if len(image) < HEADER_LENGTH:
        raise ValueError("Firmware image is smaller than the header.")
    if image[: len(MAGIC)] != MAGIC:
        raise ValueError("Firmware magic value is not FWIMG.")
    major, minor, patch = image[5], image[6], image[7]
    payload_length = struct.unpack(">I", image[8:12])[0]
    raw_name = image[12 : 12 + NAME_FIELD_LENGTH]
    name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
    if HEADER_LENGTH + payload_length != len(image):
        raise ValueError("Payload length in the header does not match the file size.")
    return FirmwareInfo(
        name=name,
        version=f"{major}.{minor}.{patch}",
        payload_length=payload_length,
        image_length=len(image),
        sha256=sha256_digest(image).hex(),
    )


def sign_firmware(
    firmware_path=FIRMWARE_PATH,
    signature_path=SIGNATURE_PATH,
    hash_path=SIGNATURE_HASH_PATH,
    private_key: RSAPrivateKey | None = None,
) -> tuple[bytes, bytes]:
    """Hash the firmware with SHA-256 and sign that digest with RSA-PSS.

    Returns the raw digest and the signature. The saved hash file is for
    inspection only. The bootloader always recomputes the digest itself.
    """
    ensure_directories()
    image = firmware_path.read_bytes()
    if not image:
        raise ValueError("Refusing to sign an empty firmware image.")
    digest = sha256_digest(image)
    key = load_private_key() if private_key is None else private_key
    signature = key.sign(digest, pss_padding(), prehashed_sha256())
    signature_path.write_bytes(signature)
    hash_path.write_text(digest.hex() + "\n", encoding="ascii")
    return digest, signature


def _payload() -> bytes:
    """Deterministic payload: a text banner plus a calibration table."""
    banner = (
        b"FW-BANNER: Secure Boot Demonstration Image\n"
        b"TARGET: cortex-m4-sim\n"
        b"VERSION: 1.0.0\n"
        b"ENTRY: 0x08000100\n"
    )
    table = bytes((index * 17 + 3) & 0xFF for index in range(1024))
    return banner + table


def main() -> None:
    image = write_firmware()
    info = parse_firmware(image)
    print(f"Mock firmware written to {display_path(FIRMWARE_PATH)}")
    print(f"Name: {info.name}")
    print(f"Version: {info.version}")
    print(f"Size: {info.image_length} bytes")
    print(f"SHA-256: {info.sha256}")
    print("Any previous signature for this path was removed. Sign the image before boot.")


if __name__ == "__main__":
    main()
