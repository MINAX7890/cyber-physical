"""Build, import, hash, and sign firmware through the existing backend."""

from pathlib import Path
from tkinter import filedialog

import customtkinter as ctk

from gui.components import Card, StatusRow, action_button, page_title
from gui.theme import FONT, MONO, TEXT
from src.crypto_common import sha256_digest
from src.firmware import parse_firmware, sign_firmware, write_firmware
from src.paths import (
    FIRMWARE_DIR,
    FIRMWARE_PATH,
    SIGNATURE_PATH,
    SIGNATURES_DIR,
    display_path,
    ensure_directories,
)


class FirmwarePage(ctk.CTkScrollableFrame):
    def __init__(self, master, app):
        super().__init__(master, fg_color="transparent")
        self.app = app
        self.active = FIRMWARE_PATH
        page_title(self, "Firmware Management", "Create a mock image or import a local binary. Signing uses the encrypted private key and saves an RSA-PSS signature.")

        card = Card(self, "Active firmware")
        card.pack(fill="x", pady=4)
        self.file_row = StatusRow(card, "File")
        self.file_row.pack(fill="x", padx=12, pady=4)
        self.size_row = StatusRow(card, "Size")
        self.size_row.pack(fill="x", padx=12, pady=4)
        self.hash_row = StatusRow(card, "SHA-256")
        self.hash_row.pack(fill="x", padx=12, pady=4)
        self.sig_row = StatusRow(card, "Signature")
        self.sig_row.pack(fill="x", padx=12, pady=(4, 8))
        self.hash_value = ctk.CTkLabel(card, text="", text_color=TEXT, font=(MONO, 12), anchor="w", justify="left", wraplength=780)
        self.hash_value.pack(anchor="w", padx=16, pady=(0, 12))

        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(fill="x", pady=8)
        self.generate_button = action_button(bar, "Generate mock firmware", self.on_generate)
        self.import_button = action_button(bar, "Import firmware", self.on_import, primary=False)
        self.sign_button = action_button(bar, "Sign firmware", self.on_sign, primary=False)
        for button in (self.generate_button, self.import_button, self.sign_button):
            button.pack(side="left", padx=(0, 8))

    def on_generate(self) -> None:
        if not self.app.confirm("Generate firmware", "This replaces firmware.bin and removes its current signature."):
            return
        self.app.task("Generating mock firmware...", write_firmware, self._generated)

    def _generated(self, _image: bytes) -> None:
        self.active = FIRMWARE_PATH
        self.app.notify(f"Mock firmware written to {display_path(FIRMWARE_PATH)}. Sign it before verification.", ok=True)

    def on_import(self) -> None:
        selected = filedialog.askopenfilename(
            parent=self.app, title="Import firmware binary",
            filetypes=[("Firmware", "*.bin"), ("All files", "*.*")],
        )
        if not selected:
            return
        source = Path(selected)

        def copy() -> Path:
            data = source.read_bytes()
            if not data:
                raise ValueError("The selected firmware file is empty.")
            ensure_directories()
            dest = FIRMWARE_DIR / "imported.bin"
            dest.write_bytes(data)
            return dest

        self.app.task("Importing firmware...", copy, self._imported)

    def _imported(self, dest: Path) -> None:
        self.active = dest
        self.app.notify(f"Imported {dest.name} into the project firmware folder.", ok=True)

    def on_sign(self) -> None:
        path = self.active
        if not path.is_file():
            self.app.notify("Generate or import firmware before signing.", error=True)
            return

        def work():
            if path.resolve() == FIRMWARE_PATH.resolve():
                return sign_firmware()
            ensure_directories()
            return sign_firmware(path, SIGNATURES_DIR / "imported.sig", SIGNATURES_DIR / "imported.sha256")

        self.app.task("Signing firmware...", work, self._signed)

    def _signed(self, result) -> None:
        digest, signature = result
        self.app.notify(f"Signature saved ({len(signature)} bytes). SHA-256 {digest.hex()}", ok=True)

    def _signature_for(self, path: Path) -> Path:
        if path.resolve() == FIRMWARE_PATH.resolve():
            return SIGNATURE_PATH
        return SIGNATURES_DIR / "imported.sig"

    def refresh(self) -> None:
        path = self.active
        if not path.is_file():
            self.file_row.set("Missing", "warn")
            self.size_row.set("—", "muted")
            self.hash_row.set("—", "muted")
            self.sig_row.set("Missing", "warn")
            self.hash_value.configure(text="")
            return
        data = path.read_bytes()
        digest = sha256_digest(data).hex()
        shown = display_path(path)
        self.size_row.set(f"{len(data)} bytes", "info")
        self.hash_row.set("Computed", "info")
        self.hash_value.configure(text=digest)
        sig = self._signature_for(path)
        if sig.is_file() and sig.stat().st_size > 0:
            self.sig_row.set(f"Present · {sig.stat().st_size} bytes · {display_path(sig)}", "ok")
        else:
            self.sig_row.set("Missing", "warn")
        try:
            info = parse_firmware(data)
            self.file_row.set(f"{shown} · {info.name} {info.version}", "ok")
        except ValueError:
            self.file_row.set(shown, "ok")
