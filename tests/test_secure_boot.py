"""Automated checks for key generation, signing, and the five boot decisions."""

from pathlib import Path

from cryptography.hazmat.primitives import serialization

from src.bootloader import verify_and_boot
from src.crypto_common import sha256_digest
from src.firmware import HEADER_LENGTH, build_mock_firmware, parse_firmware, write_firmware
from src.keygen import generate_key_pair, load_private_key, load_public_key
from src.paths import (
    FIRMWARE_PATH,
    MISSING_SIGNATURE_PATH,
    MODIFIED_FIRMWARE_PATH,
    PASSPHRASE_PATH,
    PRIVATE_KEY_PATH,
    PUBLIC_KEY_PATH,
    SIGNATURE_PATH,
)
from src.security_tests import run_all_tests
from src.tamper import TAMPER_OFFSET, modify_firmware


def test_firmware_layout_is_stable():
    image = build_mock_firmware()
    assert image[:5] == b"FWIMG"
    assert len(image) > HEADER_LENGTH
    info = parse_firmware(image)
    assert info.name == "demo-boot-fw"
    assert info.version == "1.0.0"
    assert info.image_length == len(image)
    assert sha256_digest(image).hex() == info.sha256


def test_private_key_is_encrypted_pem():
    generate_key_pair()
    pem = PRIVATE_KEY_PATH.read_text(encoding="ascii")
    assert pem.startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert PASSPHRASE_PATH.is_file()
    passphrase = PASSPHRASE_PATH.read_bytes().strip()
    assert passphrase not in PRIVATE_KEY_PATH.read_bytes()
    public_key = load_public_key()
    assert public_key.key_size == 2048
    private_key = load_private_key()
    assert private_key.key_size == 2048
    private_numbers = private_key.private_numbers()
    assert private_numbers.public_numbers.e == 65537


def test_saved_public_key_matches_private_key():
    generate_key_pair()
    private_key = load_private_key()
    stored_public = load_public_key()
    derived = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    assert stored_public.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ) == derived


def test_modified_byte_changes_digest_only_at_the_tamper_offset():
    write_firmware()
    original = FIRMWARE_PATH.read_bytes()
    report = modify_firmware()
    modified = MODIFIED_FIRMWARE_PATH.read_bytes()
    assert report.offset == TAMPER_OFFSET
    assert original[TAMPER_OFFSET] != modified[TAMPER_OFFSET]
    assert sha256_digest(original) != sha256_digest(modified)
    unchanged = bytearray(modified)
    unchanged[TAMPER_OFFSET] = original[TAMPER_OFFSET]
    assert bytes(unchanged) == original


def test_five_security_decisions():
    results = run_all_tests()
    assert [item.number for item in results] == [1, 2, 3, 4, 5]
    assert [item.expected for item in results] == [
        "BOOT ALLOWED",
        "BOOT HALTED",
        "BOOT HALTED",
        "BOOT HALTED",
        "BOOT HALTED",
    ]
    assert all(item.passed for item in results)
    assert SIGNATURE_PATH.is_file()
    assert not MISSING_SIGNATURE_PATH.exists()


def test_bootloader_rejects_empty_signature(tmp_path: Path):
    generate_key_pair()
    write_firmware()
    empty_sig = tmp_path / "empty.sig"
    empty_sig.write_bytes(b"")
    result = verify_and_boot(FIRMWARE_PATH, PUBLIC_KEY_PATH, empty_sig)
    assert result.allowed is False
    assert result.decision == "BOOT HALTED"
