"""Secure boot verification. Every result is a BootResult from the backend."""

from pathlib import Path
from tkinter import filedialog

import customtkinter as ctk

from gui.components import Card, action_button, fill_log, page_title
from gui.theme import BAD_BG, FONT, GREEN, MONO, MUTED, OK_BG, RED, TEXT, boot_title
from src.bootloader import verify_and_boot
from src.keygen import generate_untrusted_public_key
from src.paths import (
    CORRUPTED_SIGNATURE_PATH,
    FIRMWARE_PATH,
    MISSING_SIGNATURE_PATH,
    PUBLIC_KEY_PATH,
    SIGNATURE_PATH,
    UNTRUSTED_PUBLIC_KEY_PATH,
)
from src.tamper import corrupt_signature


class VerifyPage(ctk.CTkScrollableFrame):
    def __init__(self, master, app):
        super().__init__(master, fg_color="transparent")
        self.app = app
        page_title(self, "Secure Boot Verification", "The bootloader loads the public key, hashes the selected image, and checks the RSA-PSS signature.")

        form = Card(self, "Inputs")
        form.pack(fill="x", pady=4)
        self.fw_var = ctk.StringVar(value=str(FIRMWARE_PATH))
        self.sig_var = ctk.StringVar(value=str(SIGNATURE_PATH))
        self.key_var = ctk.StringVar(value=str(PUBLIC_KEY_PATH))
        self.firmware_browse = self._row(form, "Firmware", self.fw_var, "Select firmware")
        self.signature_browse = self._row(form, "Signature", self.sig_var, "Select signature")
        self.key_browse = self._row(form, "Public key", self.key_var, "Select public key")

        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(fill="x", pady=8)
        self.verify_button = action_button(bar, "Verify signature", self.verify_selected)
        self.wrong_key_button = action_button(bar, "Incorrect public key", self.verify_wrong_key, primary=False)
        self.missing_button = action_button(bar, "Missing signature", self.verify_missing, primary=False)
        self.corrupt_button = action_button(bar, "Corrupted signature", self.verify_corrupt, primary=False)
        for button in (self.verify_button, self.wrong_key_button, self.missing_button, self.corrupt_button):
            button.pack(side="left", padx=(0, 8))

        self.result = ctk.CTkFrame(self, fg_color="#132033", corner_radius=12)
        self.result.pack(fill="x", pady=6)
        self.result_label = ctk.CTkLabel(self.result, text="NO RESULT YET", font=(FONT, 20, "bold"), text_color=MUTED, anchor="w")
        self.result_label.pack(anchor="w", padx=16, pady=(12, 2))
        self.reason = ctk.CTkLabel(self.result, text="Run verification to see the bootloader decision.", text_color=MUTED, font=(FONT, 12), anchor="w", justify="left", wraplength=780)
        self.reason.pack(anchor="w", padx=16, pady=(0, 12))

        stages = Card(self, "Verification process")
        stages.pack(fill="x", pady=6)
        self.stages = ctk.CTkTextbox(stages, height=180, font=(MONO, 12), fg_color="#0E1828", text_color=TEXT)
        self.stages.pack(fill="x", padx=12, pady=(4, 12))

    def _row(self, parent, label: str, variable: ctk.StringVar, title: str) -> ctk.CTkButton:
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", padx=12, pady=4)
        ctk.CTkLabel(row, text=label, width=90, anchor="w", text_color=MUTED, font=(FONT, 12)).pack(side="left")
        entry = ctk.CTkEntry(row, textvariable=variable, height=32, font=(MONO, 11))
        entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        button = action_button(row, "Browse", lambda v=variable, t=title: self._browse(v, t), primary=False)
        button.pack(side="left")
        return button

    def _browse(self, variable: ctk.StringVar, title: str) -> None:
        selected = filedialog.askopenfilename(parent=self.app, title=title)
        if selected:
            variable.set(selected)

    def verify_selected(self) -> None:
        self._run(Path(self.fw_var.get()), Path(self.key_var.get()), Path(self.sig_var.get()), "Verifying firmware...")

    def verify_wrong_key(self) -> None:
        if not self.app.confirm("Incorrect public key", "This creates a different RSA public key and checks the current signature against it."):
            return

        def work():
            generate_untrusted_public_key()
            return verify_and_boot(Path(self.fw_var.get()), UNTRUSTED_PUBLIC_KEY_PATH, Path(self.sig_var.get()))

        self.app.task("Verifying with an incorrect public key...", work, self._show)

    def verify_missing(self) -> None:
        if MISSING_SIGNATURE_PATH.exists():
            MISSING_SIGNATURE_PATH.unlink()
        self._run(Path(self.fw_var.get()), Path(self.key_var.get()), MISSING_SIGNATURE_PATH, "Verifying with a missing signature...")

    def verify_corrupt(self) -> None:
        source = Path(self.sig_var.get())
        if not source.is_file():
            self.app.notify("There is no signature to corrupt. Sign the firmware first.", error=True)
            return

        def work():
            corrupt_signature(source, CORRUPTED_SIGNATURE_PATH)
            return verify_and_boot(Path(self.fw_var.get()), Path(self.key_var.get()), CORRUPTED_SIGNATURE_PATH)

        self.app.task("Verifying a corrupted signature...", work, self._show)

    def _run(self, firmware: Path, key: Path, signature: Path, message: str) -> None:
        self.app.task(message, lambda: verify_and_boot(firmware, key, signature), self._show)

    def _show(self, result) -> None:
        self.app.last_result = result
        allowed = result.allowed
        self.result.configure(fg_color=OK_BG if allowed else BAD_BG)
        self.result_label.configure(text=boot_title(allowed), text_color=GREEN if allowed else RED)
        self.reason.configure(
            text=f"{result.reason}\nBootloader decision: {result.decision}",
            text_color=TEXT,
        )
        fill_log(self.stages, "\n".join(result.stages))
        self.app.notify(boot_title(allowed), ok=allowed, error=not allowed)

    def refresh(self) -> None:
        return
