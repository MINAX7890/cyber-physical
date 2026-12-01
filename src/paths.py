"""Project directories for keys, firmware, signatures, and logs."""

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEYS_DIR = ROOT / "keys"
FIRMWARE_DIR = ROOT / "firmware"
SIGNATURES_DIR = ROOT / "signatures"
LOGS_DIR = ROOT / "logs"

PRIVATE_KEY_PATH = KEYS_DIR / "private_key.pem"
PUBLIC_KEY_PATH = KEYS_DIR / "public_key.pem"
PASSPHRASE_PATH = KEYS_DIR / "passphrase.txt"
UNTRUSTED_PUBLIC_KEY_PATH = KEYS_DIR / "untrusted_public.pem"

FIRMWARE_PATH = FIRMWARE_DIR / "firmware.bin"
MODIFIED_FIRMWARE_PATH = FIRMWARE_DIR / "firmware_modified.bin"

SIGNATURE_PATH = SIGNATURES_DIR / "firmware.sig"
SIGNATURE_HASH_PATH = SIGNATURES_DIR / "firmware.sha256"
CORRUPTED_SIGNATURE_PATH = SIGNATURES_DIR / "firmware_corrupted.sig"
MISSING_SIGNATURE_PATH = SIGNATURES_DIR / "missing_firmware.sig"

SECURITY_LOG_PATH = LOGS_DIR / "security.log"
TEST_RESULTS_PATH = LOGS_DIR / "test_results.txt"


def ensure_directories() -> None:
    """Create the artifact folders used by the simulation."""
    for directory in (KEYS_DIR, FIRMWARE_DIR, SIGNATURES_DIR, LOGS_DIR):
        directory.mkdir(parents=True, exist_ok=True)


def display_path(path: Path) -> str:
    """Return a project-relative path for terminal output."""
    try:
        relative = path.resolve().relative_to(ROOT)
    except ValueError:
        return str(path)
    return relative.as_posix()
