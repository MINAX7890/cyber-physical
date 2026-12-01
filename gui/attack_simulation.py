"""Tamper one local firmware byte and show the bootloader rejecting it."""

import customtkinter as ctk

from gui.components import Card, action_button, page_title
from gui.theme import BAD_BG, FONT, GREEN, MONO, MUTED, OK_BG, RED, TEXT, boot_title
from src.bootloader import verify_and_boot
from src.crypto_common import sha256_digest
from src.paths import FIRMWARE_PATH, MODIFIED_FIRMWARE_PATH, PUBLIC_KEY_PATH, SIGNATURE_PATH, display_path
from src.tamper import format_tamper_report, modify_firmware


class AttackPage(ctk.CTkScrollableFrame):
    def __init__(self, master, app):
        super().__init__(master, fg_color="transparent")
        self.app = app
        page_title(
            self,
            "Attack Simulation",
            "Changes one byte inside this project's firmware folder, then runs the real bootloader against the original signature.",
        )

        card = Card(self, "Original firmware")
        card.pack(fill="x", pady=4)
        self.original = ctk.CTkLabel(card, text="", justify="left", anchor="w", text_color=TEXT, font=(MONO, 12), wraplength=780)
        self.original.pack(anchor="w", padx=16, pady=(4, 12))

        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(fill="x", pady=8)
        self.create_button = action_button(bar, "Create modified copy", self.on_create)
        self.tamper_button = action_button(bar, "Simulate firmware tampering", self.on_tamper, primary=False)
        self.verify_button = action_button(bar, "Run bootloader verification", self.on_verify, primary=False)
        for button in (self.create_button, self.tamper_button, self.verify_button):
            button.pack(side="left", padx=(0, 8))

        detail = Card(self, "Integrity check")
        detail.pack(fill="x", pady=4)
        self.detail = ctk.CTkLabel(detail, text="No modified image yet.", justify="left", anchor="w", text_color=MUTED, font=(FONT, 12), wraplength=780)
        self.detail.pack(anchor="w", padx=16, pady=(4, 12))

        self.result = ctk.CTkFrame(self, fg_color="#132033", corner_radius=12)
        self.result.pack(fill="x", pady=6)
        self.result_label = ctk.CTkLabel(self.result, text="NO RESULT YET", font=(FONT, 20, "bold"), text_color=MUTED, anchor="w")
        self.result_label.pack(anchor="w", padx=16, pady=(12, 2))
        self.reason = ctk.CTkLabel(self.result, text="Verification has not been run on the modified image.", text_color=MUTED, font=(FONT, 12), anchor="w", justify="left", wraplength=780)
        self.reason.pack(anchor="w", padx=16, pady=(0, 12))

    def on_create(self) -> None:
        self._tamper("Creating a modified firmware copy...")

    def on_tamper(self) -> None:
        self._tamper("Simulating firmware tampering...")

    def _tamper(self, message: str) -> None:
        if not FIRMWARE_PATH.is_file():
            self.app.notify("Generate firmware before simulating an attack.", error=True)
            return
        self.app.task(message, modify_firmware, self._tampered)

    def _tampered(self, report) -> None:
        original = sha256_digest(FIRMWARE_PATH.read_bytes()).hex()
        modified = sha256_digest(MODIFIED_FIRMWARE_PATH.read_bytes()).hex()
        failed = original != modified
        self.detail.configure(
            text=(
                f"{format_tamper_report(report)}\n"
                f"Original SHA-256: {original}\n"
                f"Modified SHA-256: {modified}\n"
                + ("Integrity failure detected. The digests differ." if failed else "Digests match.")
            ),
            text_color=TEXT,
        )
        self.app.notify("Modified firmware written inside the project firmware folder.", ok=True)

    def on_verify(self) -> None:
        if not MODIFIED_FIRMWARE_PATH.is_file():
            self.app.notify("Create a modified copy before verification.", error=True)
            return
        if not SIGNATURE_PATH.is_file():
            self.app.notify("The original signature is missing. Sign the firmware first.", error=True)
            return

        def work():
            return verify_and_boot(MODIFIED_FIRMWARE_PATH, PUBLIC_KEY_PATH, SIGNATURE_PATH)

        self.app.task("Verifying modified firmware...", work, self._show)

    def _show(self, result) -> None:
        self.app.last_result = result
        allowed = result.allowed
        self.result.configure(fg_color=OK_BG if allowed else BAD_BG)
        self.result_label.configure(text=boot_title(allowed), text_color=GREEN if allowed else RED)
        self.reason.configure(text=f"{result.reason}\nBootloader decision: {result.decision}", text_color=TEXT)
        self.app.notify(boot_title(allowed), ok=allowed, error=not allowed)

    def refresh(self) -> None:
        if not FIRMWARE_PATH.is_file():
            self.original.configure(text="firmware.bin is missing.")
            return
        data = FIRMWARE_PATH.read_bytes()
        self.original.configure(
            text=f"{display_path(FIRMWARE_PATH)}\n{len(data)} bytes\nSHA-256 {sha256_digest(data).hex()}"
        )
