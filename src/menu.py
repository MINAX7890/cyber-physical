"""Terminal menu for the secure-boot laboratory."""

from src.bootloader import verify_and_boot
from src.firmware import parse_firmware, sign_firmware, write_firmware
from src.keygen import generate_key_pair
from src.paths import (
    FIRMWARE_PATH,
    MODIFIED_FIRMWARE_PATH,
    PRIVATE_KEY_PATH,
    PUBLIC_KEY_PATH,
    SIGNATURE_HASH_PATH,
    SIGNATURE_PATH,
    display_path,
)
from src.security_tests import run_all_tests
from src.tamper import format_tamper_report, modify_firmware


MENU = """
Software Secure Boot and Root-of-Trust Simulation
-------------------------------------------------
1. Generate RSA keys
2. Generate mock firmware
3. Sign firmware
4. Verify firmware
5. Simulate firmware modification
6. Run all security tests
7. Exit
"""


def run_menu() -> None:
    """Present the laboratory menu until the user exits."""
    while True:
        print(MENU)
        try:
            choice = input("Select an option [1-7]: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting.")
            return
        print()
        if choice == "1":
            _generate_keys()
        elif choice == "2":
            _generate_firmware()
        elif choice == "3":
            _sign_firmware()
        elif choice == "4":
            _verify_firmware()
        elif choice == "5":
            _simulate_modification()
        elif choice == "6":
            _run_tests()
        elif choice == "7":
            print("Exiting.")
            return
        else:
            print("Choose a number from 1 to 7.")


def _generate_keys() -> None:
    generate_key_pair()
    print("RSA-2048 key pair generated.")
    print(f"Public key:  {display_path(PUBLIC_KEY_PATH)}")
    print(f"Private key: {display_path(PRIVATE_KEY_PATH)} (encrypted PKCS#8 PEM)")
    print("The passphrase is stored in keys/passphrase.txt and is not printed.")
    print("Any previous firmware signature was removed because the key changed.")


def _generate_firmware() -> None:
    image = write_firmware()
    info = parse_firmware(image)
    print(f"Mock firmware written to {display_path(FIRMWARE_PATH)}")
    print(f"Name: {info.name}    Version: {info.version}    Size: {info.image_length} bytes")
    print(f"SHA-256: {info.sha256}")
    print("Sign this image before attempting verification.")


def _sign_firmware() -> None:
    if not FIRMWARE_PATH.is_file():
        print("No firmware image found. Generate mock firmware first.")
        return
    if not PRIVATE_KEY_PATH.is_file():
        print("No private key found. Generate RSA keys first.")
        return
    try:
        digest, signature = sign_firmware()
    except Exception as exc:
        print(f"Signing failed: {exc}")
        return
    print(f"SHA-256: {digest.hex()}")
    print(f"Signature ({len(signature)} bytes) written to {display_path(SIGNATURE_PATH)}")
    print(f"Digest record written to {display_path(SIGNATURE_HASH_PATH)}")
    print("The digest file is for inspection. The bootloader recomputes SHA-256 itself.")


def _verify_firmware() -> None:
    if not FIRMWARE_PATH.is_file():
        print("No firmware image found. Generate mock firmware first.")
        return
    verify_and_boot()


def _simulate_modification() -> None:
    if not FIRMWARE_PATH.is_file():
        print("No firmware image found. Generate mock firmware first.")
        return
    report = modify_firmware()
    print(format_tamper_report(report))
    print()
    print("Passing the modified image to the bootloader with the original signature.")
    print()
    verify_and_boot(
        firmware_path=MODIFIED_FIRMWARE_PATH,
        signature_path=SIGNATURE_PATH,
    )


def _run_tests() -> None:
    results = run_all_tests()
    failed = [item for item in results if not item.passed]
    if failed:
        print(f"{len(failed)} security test(s) failed. See logs/test_results.txt.")
    else:
        print("All security tests passed. Full report: logs/test_results.txt")
