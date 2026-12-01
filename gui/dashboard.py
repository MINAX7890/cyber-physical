"""System overview. Status comes from files and the last real boot result."""

import customtkinter as ctk

from gui.components import Card, StatusRow, action_button, fill_log, page_title
from gui.theme import FONT, MONO, MUTED, TEXT
from src.crypto_common import sha256_digest
from src.keygen import load_public_key
from src.paths import FIRMWARE_PATH, PRIVATE_KEY_PATH, PUBLIC_KEY_PATH, SECURITY_LOG_PATH, SIGNATURE_PATH


class DashboardPage(ctk.CTkScrollableFrame):
    def __init__(self, master, app):
        super().__init__(master, fg_color="transparent")
        self.app = app
        page_title(self, "Dashboard", "Secure boot status for this workstation. Verification state changes only after a real signature check.")

        row = ctk.CTkFrame(self, fg_color="transparent")
        row.pack(fill="x", pady=4)
        left = Card(row, "System status")
        left.pack(side="left", fill="both", expand=True, padx=(0, 8))
        self.system = StatusRow(left, "Bootloader")
        self.system.pack(fill="x", padx=12, pady=4)
        self.keys = StatusRow(left, "RSA key")
        self.keys.pack(fill="x", padx=12, pady=4)
        self.integrity = StatusRow(left, "Firmware integrity")
        self.integrity.pack(fill="x", padx=12, pady=(4, 12))

        right = Card(row, "SHA-256")
        right.pack(side="left", fill="both", expand=True)
        ctk.CTkLabel(
            right,
            text="Digest size 256 bits. The signer and the bootloader both use SHA-256 with RSA-PSS and MGF1-SHA-256. The bootloader hashes the image itself.",
            text_color=MUTED, font=(FONT, 12), wraplength=360, justify="left",
        ).pack(anchor="w", padx=16, pady=(4, 14))

        latest = Card(self, "Latest verification")
        latest.pack(fill="x", pady=8)
        self.latest = ctk.CTkLabel(latest, text="No verification yet", text_color=TEXT, font=(FONT, 18, "bold"), anchor="w")
        self.latest.pack(anchor="w", padx=16, pady=(4, 2))
        self.latest_detail = ctk.CTkLabel(latest, text="Use Secure Boot or a quick action to run the bootloader.", text_color=MUTED, font=(FONT, 12), anchor="w", justify="left", wraplength=760)
        self.latest_detail.pack(anchor="w", padx=16, pady=(0, 12))

        actions = Card(self, "Quick actions")
        actions.pack(fill="x", pady=4)
        bar = ctk.CTkFrame(actions, fg_color="transparent")
        bar.pack(fill="x", padx=12, pady=(4, 12))
        self.keys_button = action_button(bar, "Generate keys", lambda: app.pages["keys"].on_generate())
        self.firmware_button = action_button(bar, "Generate firmware", lambda: app.pages["firmware"].on_generate(), primary=False)
        self.sign_button = action_button(bar, "Sign firmware", lambda: app.pages["firmware"].on_sign(), primary=False)
        self.verify_button = action_button(bar, "Verify firmware", lambda: app.pages["verify"].verify_selected(), primary=False)
        self.attack_button = action_button(bar, "Attack simulation", lambda: app.show("attack"), primary=False)
        for button in (self.keys_button, self.firmware_button, self.sign_button, self.verify_button, self.attack_button):
            button.pack(side="left", padx=(0, 8))

        activity = Card(self, "Recent security activity")
        activity.pack(fill="x", pady=8)
        self.log = ctk.CTkTextbox(activity, height=160, font=(MONO, 11), fg_color="#0E1828", text_color=TEXT)
        self.log.pack(fill="x", padx=12, pady=(4, 12))

    def refresh(self) -> None:
        if PUBLIC_KEY_PATH.is_file() and PRIVATE_KEY_PATH.is_file():
            try:
                key = load_public_key()
                self.system.set("Root of Trust loaded", "ok")
                self.keys.set(f"RSA-{key.key_size} public key on disk", "ok")
            except Exception as exc:
                self.system.set("Root of Trust unreadable", "bad")
                self.keys.set(str(exc), "bad")
        else:
            self.system.set("Keys not generated", "warn")
            self.keys.set("Missing", "warn")

        result = self.app.last_result
        if not FIRMWARE_PATH.is_file():
            self.integrity.set("No firmware image", "warn")
        else:
            digest = sha256_digest(FIRMWARE_PATH.read_bytes()).hex()
            if result and result.firmware_sha256 == digest and result.allowed:
                self.integrity.set("Verified", "ok")
            elif result and result.firmware_sha256 == digest and not result.allowed:
                self.integrity.set("Blocked", "bad")
            elif not SIGNATURE_PATH.is_file():
                self.integrity.set("Unsigned", "warn")
            else:
                self.integrity.set("Not verified", "warn")

        if result is None:
            self.latest.configure(text="No verification yet", text_color=TEXT)
            self.latest_detail.configure(text="Use Secure Boot or a quick action to run the bootloader.")
        else:
            from gui.theme import GREEN, RED, boot_title
            self.latest.configure(text=boot_title(result.allowed), text_color=GREEN if result.allowed else RED)
            self.latest_detail.configure(text=f"{result.reason}  Bootloader decision: {result.decision}")

        text = ""
        if SECURITY_LOG_PATH.is_file():
            lines = SECURITY_LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
            text = "\n".join(lines[-18:])
        fill_log(self.log, text)
