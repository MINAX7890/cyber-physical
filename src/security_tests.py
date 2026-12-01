"""Five security tests required by the project brief.

1. Original firmware + correct signature = BOOT ALLOWED.
2. Modified firmware + original signature = BOOT HALTED.
3. Original firmware + incorrect public key = BOOT HALTED.
4. Missing signature = BOOT HALTED.
5. Corrupted signature = BOOT HALTED.
"""

from dataclasses import dataclass
from datetime import datetime, timezone

from src.bootloader import verify_and_boot
from src.firmware import sign_firmware, write_firmware
from src.keygen import generate_key_pair, generate_untrusted_public_key
from src.paths import (
    CORRUPTED_SIGNATURE_PATH,
    FIRMWARE_PATH,
    MISSING_SIGNATURE_PATH,
    MODIFIED_FIRMWARE_PATH,
    PUBLIC_KEY_PATH,
    SIGNATURE_PATH,
    TEST_RESULTS_PATH,
    UNTRUSTED_PUBLIC_KEY_PATH,
    ensure_directories,
)
from src.tamper import corrupt_signature, format_tamper_report, modify_firmware


@dataclass(frozen=True)
class SecurityTestResult:
    number: int
    name: str
    expected: str
    actual: str
    passed: bool
    detail: str


def run_all_tests() -> list[SecurityTestResult]:
    """Rebuild the trusted artifacts, then execute every security test."""
    ensure_directories()
    _prepare_artifacts()
    if MISSING_SIGNATURE_PATH.exists():
        MISSING_SIGNATURE_PATH.unlink()

    cases = [
        (
            1,
            "Original firmware + correct signature",
            "BOOT ALLOWED",
            lambda: verify_and_boot(
                FIRMWARE_PATH, PUBLIC_KEY_PATH, SIGNATURE_PATH
            ),
        ),
        (
            2,
            "Modified firmware + original signature",
            "BOOT HALTED",
            lambda: verify_and_boot(
                MODIFIED_FIRMWARE_PATH, PUBLIC_KEY_PATH, SIGNATURE_PATH
            ),
        ),
        (
            3,
            "Original firmware + incorrect public key",
            "BOOT HALTED",
            lambda: verify_and_boot(
                FIRMWARE_PATH, UNTRUSTED_PUBLIC_KEY_PATH, SIGNATURE_PATH
            ),
        ),
        (
            4,
            "Missing signature",
            "BOOT HALTED",
            lambda: verify_and_boot(
                FIRMWARE_PATH, PUBLIC_KEY_PATH, MISSING_SIGNATURE_PATH
            ),
        ),
        (
            5,
            "Corrupted signature",
            "BOOT HALTED",
            lambda: verify_and_boot(
                FIRMWARE_PATH, PUBLIC_KEY_PATH, CORRUPTED_SIGNATURE_PATH
            ),
        ),
    ]

    results: list[SecurityTestResult] = []
    for number, name, expected, action in cases:
        print("=" * 72)
        print(f"TEST {number}: {name}")
        print(f"Expected: {expected}")
        print("=" * 72)
        outcome = action()
        passed = outcome.decision == expected
        detail = outcome.reason
        results.append(
            SecurityTestResult(
                number=number,
                name=name,
                expected=expected,
                actual=outcome.decision,
                passed=passed,
                detail=detail,
            )
        )
        print(f"TEST {number} RESULT: {'PASS' if passed else 'FAIL'}")
        print()

    report = format_report(results)
    TEST_RESULTS_PATH.write_text(report, encoding="utf-8")
    print(report)
    return results


def format_report(results: list[SecurityTestResult]) -> str:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        "Secure Boot security test report",
        f"Generated: {timestamp}",
        "",
        f"{'ID':<4}{'Case':<48}{'Expected':<16}{'Actual':<16}Result",
        "-" * 92,
    ]
    for item in results:
        status = "PASS" if item.passed else "FAIL"
        lines.append(
            f"{item.number:<4}{item.name:<48}{item.expected:<16}{item.actual:<16}{status}"
        )
        lines.append(f"    {item.detail}")
    passed = sum(1 for item in results if item.passed)
    lines.append("-" * 92)
    lines.append(f"{passed}/{len(results)} tests passed")
    lines.append("")
    return "\n".join(lines)


def _prepare_artifacts() -> None:
    generate_key_pair()
    write_firmware()
    sign_firmware()
    report = modify_firmware()
    print(format_tamper_report(report))
    print()
    generate_untrusted_public_key()
    corrupt_signature(SIGNATURE_PATH, CORRUPTED_SIGNATURE_PATH)
    print(f"Untrusted public key written to {UNTRUSTED_PUBLIC_KEY_PATH.name}")
    print(f"Corrupted signature written to {CORRUPTED_SIGNATURE_PATH.name}")
    print("Trusted signature file was left intact.")
    print()


def main() -> None:
    results = run_all_tests()
    raise SystemExit(0 if all(item.passed for item in results) else 1)


if __name__ == "__main__":
    main()
