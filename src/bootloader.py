"""Module 3: simulated secure bootloader.

The bootloader trusts one public key, the software Root of Trust. It loads
the firmware from "untrusted storage", hashes it, and checks the RSA-PSS
signature. Execution is simulated only after verification succeeds.
"""

from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from src.crypto_common import prehashed_sha256, pss_padding, sha256_digest
from src.firmware import parse_firmware
from src.keygen import load_public_key
from src.logutil import get_logger
from src.paths import (
    FIRMWARE_PATH,
    PUBLIC_KEY_PATH,
    SIGNATURE_PATH,
    display_path,
    ensure_directories,
)


@dataclass
class BootResult:
    """Outcome of one boot attempt."""

    allowed: bool
    decision: str
    reason: str
    stages: list[str] = field(default_factory=list)
    firmware_sha256: str | None = None
    execution_log: list[str] = field(default_factory=list)

    def render(self) -> str:
        banner = _banner(self.decision)
        lines = [
            "=== Secure Bootloader Verification ===",
            *self.stages,
            "",
            banner,
            self.reason,
        ]
        if self.allowed and self.execution_log:
            lines.extend(["", "--- Simulated firmware execution ---", *self.execution_log])
        elif not self.allowed:
            lines.append("Firmware execution was not started.")
        return "\n".join(lines)


def verify_and_boot(
    firmware_path=FIRMWARE_PATH,
    public_key_path=PUBLIC_KEY_PATH,
    signature_path=SIGNATURE_PATH,
) -> BootResult:
    """Run the secure-boot stages and allow execution only on a valid signature."""
    ensure_directories()
    stages: list[str] = []
    digest_hex: str | None = None

    public_key, failed = _load_root_of_trust(public_key_path, stages)
    if failed is not None:
        return _finish(failed)

    image, failed = _load_firmware(firmware_path, stages)
    if failed is not None:
        return _finish(failed)

    assert image is not None
    digest = sha256_digest(image)
    digest_hex = digest.hex()
    stages.append(f"[3] Compute SHA-256: OK ({digest_hex})")

    signature, failed = _load_signature(signature_path, stages, digest_hex)
    if failed is not None:
        return _finish(failed)

    assert public_key is not None and signature is not None
    try:
        public_key.verify(signature, digest, pss_padding(), prehashed_sha256())
    except InvalidSignature:
        stages.append(
            "[5] Verify RSA-PSS signature: FAIL "
            "(signature does not match this firmware and Root of Trust key)"
        )
        return _finish(
            _halt(
                stages,
                "Unauthorized or modified firmware was rejected.",
                digest_hex,
            )
        )
    except Exception as exc:
        stages.append(f"[5] Verify RSA-PSS signature: FAIL ({exc})")
        return _finish(
            _halt(stages, "Signature could not be verified.", digest_hex)
        )

    stages.append("[5] Verify RSA-PSS signature: OK")
    stages.append("[6] Transfer execution: BOOT ALLOWED")
    result = BootResult(
        allowed=True,
        decision="BOOT ALLOWED",
        reason="Digital signature is valid under the Root of Trust.",
        stages=stages,
        firmware_sha256=digest_hex,
        execution_log=_execution_log(image),
    )
    return _finish(result)


def _load_root_of_trust(
    public_key_path, stages: list[str]
) -> tuple[RSAPublicKey | None, BootResult | None]:
    shown = display_path(public_key_path)
    if not public_key_path.is_file():
        stages.append(f"[1] Load Root of Trust public key: FAIL (not found: {shown})")
        return None, _halt(stages, "Root of Trust public key is missing.", None)
    try:
        public_key = load_public_key(public_key_path)
    except Exception as exc:
        stages.append(f"[1] Load Root of Trust public key: FAIL ({exc})")
        return None, _halt(stages, "Root of Trust public key could not be loaded.", None)
    if public_key.key_size != 2048:
        stages.append(
            f"[1] Load Root of Trust public key: FAIL "
            f"(expected RSA-2048, found RSA-{public_key.key_size})"
        )
        return None, _halt(stages, "Root of Trust key size is not accepted.", None)
    stages.append(f"[1] Load Root of Trust public key: OK (RSA-2048, {shown})")
    return public_key, None


def _load_firmware(firmware_path, stages: list[str]) -> tuple[bytes | None, BootResult | None]:
    shown = display_path(firmware_path)
    if not firmware_path.is_file():
        stages.append(f"[2] Load firmware image: FAIL (not found: {shown})")
        return None, _halt(stages, "Firmware image is missing.", None)
    image = firmware_path.read_bytes()
    if not image:
        stages.append(f"[2] Load firmware image: FAIL (empty file: {shown})")
        return None, _halt(stages, "Firmware image is empty.", None)
    stages.append(f"[2] Load firmware image: OK ({shown}, {len(image)} bytes)")
    return image, None


def _load_signature(
    signature_path, stages: list[str], digest_hex: str
) -> tuple[bytes | None, BootResult | None]:
    shown = display_path(signature_path)
    if not signature_path.is_file():
        stages.append(f"[4] Load digital signature: FAIL (not found: {shown})")
        stages.append("[5] Verify RSA-PSS signature: SKIPPED")
        return None, _halt(stages, "Signature file is missing.", digest_hex)
    signature = signature_path.read_bytes()
    if not signature:
        stages.append(f"[4] Load digital signature: FAIL (empty file: {shown})")
        stages.append("[5] Verify RSA-PSS signature: SKIPPED")
        return None, _halt(stages, "Signature file is empty.", digest_hex)
    stages.append(
        f"[4] Load digital signature: OK ({shown}, {len(signature)} bytes)"
    )
    return signature, None


def _execution_log(image: bytes) -> list[str]:
    try:
        info = parse_firmware(image)
    except ValueError as exc:
        return [
            "Signature is valid, but the image header could not be parsed.",
            str(exc),
        ]
    return [
        f"Image name: {info.name}",
        f"Version: {info.version}",
        f"Payload: {info.payload_length} bytes",
        f"Entry (simulated): 0x08000100",
        "Device initialization routine completed.",
    ]


def _halt(stages: list[str], reason: str, digest_hex: str | None) -> BootResult:
    if not any(stage.startswith("[6]") for stage in stages):
        stages.append("[6] Transfer execution: BOOT HALTED")
    return BootResult(
        allowed=False,
        decision="BOOT HALTED",
        reason=reason,
        stages=stages,
        firmware_sha256=digest_hex,
    )


def _finish(result: BootResult) -> BootResult:
    text = result.render()
    print(text)
    print()
    get_logger().info("\n%s", text)
    return result


def _banner(decision: str) -> str:
    border = "*" * 46
    return "\n".join([border, decision.center(46), border])


def main() -> None:
    result = verify_and_boot()
    raise SystemExit(0 if result.allowed else 1)


if __name__ == "__main__":
    main()
