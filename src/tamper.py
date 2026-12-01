"""Module 4: produce a modified firmware image for a failed boot.

One payload byte is inverted. The original signature is left unchanged so
the bootloader can be shown rejecting the altered image.
"""

from dataclasses import dataclass

from src.paths import (
    FIRMWARE_PATH,
    MODIFIED_FIRMWARE_PATH,
    display_path,
    ensure_directories,
)

# Byte 200 sits in the calibration table, past the text banner.
TAMPER_OFFSET = 200


@dataclass(frozen=True)
class TamperReport:
    source: str
    destination: str
    offset: int
    original_byte: int
    modified_byte: int


def modify_firmware(
    source=FIRMWARE_PATH,
    destination=MODIFIED_FIRMWARE_PATH,
    offset: int = TAMPER_OFFSET,
) -> TamperReport:
    """Copy firmware and change one byte so its SHA-256 digest changes."""
    ensure_directories()
    original = bytearray(source.read_bytes())
    if not original:
        raise ValueError("Cannot modify an empty firmware image.")
    if offset < 0 or offset >= len(original):
        raise ValueError(f"Tamper offset {offset} is outside the image.")
    previous = original[offset]
    original[offset] = previous ^ 0xFF
    destination.write_bytes(original)
    return TamperReport(
        source=display_path(source),
        destination=display_path(destination),
        offset=offset,
        original_byte=previous,
        modified_byte=original[offset],
    )


def corrupt_signature(source, destination) -> None:
    """Write a copy of a signature with one bit flipped."""
    data = bytearray(source.read_bytes())
    if not data:
        raise ValueError("Cannot corrupt an empty signature.")
    index = len(data) // 2
    data[index] ^= 0xFF
    destination.write_bytes(data)


def format_tamper_report(report: TamperReport) -> str:
    return (
        f"Modified firmware written to {report.destination}\n"
        f"Changed byte at offset {report.offset}: "
        f"0x{report.original_byte:02X} -> 0x{report.modified_byte:02X}\n"
        "The original signature was not updated."
    )


def main() -> None:
    report = modify_firmware()
    print(format_tamper_report(report))


if __name__ == "__main__":
    main()
