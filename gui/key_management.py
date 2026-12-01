"""RSA key generation. Private key bytes are never placed in the interface."""

import customtkinter as ctk

from gui.components import Card, StatusRow, action_button, page_title
from gui.theme import FONT, MONO, MUTED, TEXT
from src.crypto_common import sha256_digest
from src.keygen import KEY_SIZE, PUBLIC_EXPONENT, generate_key_pair, load_public_key
from src.paths import PASSPHRASE_PATH, PRIVATE_KEY_PATH, PUBLIC_KEY_PATH, display_path


class KeyPage(ctk.CTkScrollableFrame):
    def __init__(self, master, app):
        super().__init__(master, fg_color="transparent")
        self.app = app
        page_title(self, "Key Management", "The public key is the device Root of Trust. The private key stays in an encrypted PEM file and is never displayed.")

        card = Card(self, "Key status")
        card.pack(fill="x", pady=4)
        self.public_row = StatusRow(card, "Public key")
        self.public_row.pack(fill="x", padx=12, pady=4)
        self.private_row = StatusRow(card, "Private key")
        self.private_row.pack(fill="x", padx=12, pady=4)
        self.pass_row = StatusRow(card, "Passphrase file")
        self.pass_row.pack(fill="x", padx=12, pady=(4, 12))

        info = Card(self, "Public key information")
        info.pack(fill="x", pady=8)
        self.info = ctk.CTkLabel(info, text="", justify="left", anchor="w", text_color=TEXT, font=(MONO, 12), wraplength=780)
        self.info.pack(anchor="w", padx=16, pady=(4, 8))
        ctk.CTkLabel(
            info,
            text="Storage: encrypted PKCS#8 PEM for the private key, SubjectPublicKeyInfo PEM for the public key. The bootloader reads only the public key.",
            text_color=MUTED, font=(FONT, 12), wraplength=780, justify="left",
        ).pack(anchor="w", padx=16, pady=(0, 12))

        self.generate_button = action_button(self, "Generate RSA key pair", self.on_generate)
        self.generate_button.pack(anchor="w", pady=8)

    def on_generate(self) -> None:
        if not self.app.confirm(
            "Generate RSA keys",
            "This writes a new RSA-2048 key pair and removes the current firmware signature.",
        ):
            return
        self.app.task("Generating RSA-2048 key pair...", generate_key_pair, self._done)

    def _done(self, _keys) -> None:
        self.app.notify("RSA-2048 key pair generated. The private key is encrypted and is not shown.", ok=True)

    def refresh(self) -> None:
        if PUBLIC_KEY_PATH.is_file():
            try:
                key = load_public_key()
                fingerprint = sha256_digest(PUBLIC_KEY_PATH.read_bytes()).hex()
                self.public_row.set(f"Present · RSA-{key.key_size}", "ok")
                self.info.configure(
                    text=(
                        f"Algorithm: RSA-{key.key_size}\n"
                        f"Public exponent: {key.public_numbers().e}\n"
                        f"Expected size: {KEY_SIZE}  exponent {PUBLIC_EXPONENT}\n"
                        f"SHA-256 fingerprint: {fingerprint}\n"
                        f"File: {display_path(PUBLIC_KEY_PATH)}"
                    )
                )
            except Exception as exc:
                self.public_row.set("Unreadable", "bad")
                self.info.configure(text=str(exc))
        else:
            self.public_row.set("Missing", "warn")
            self.info.configure(text="Generate a key pair to create the Root of Trust.")

        if not PRIVATE_KEY_PATH.is_file():
            self.private_row.set("Missing", "warn")
        else:
            header = PRIVATE_KEY_PATH.read_text(encoding="ascii", errors="ignore").splitlines()[:1]
            encrypted = bool(header) and header[0].strip() == "-----BEGIN ENCRYPTED PRIVATE KEY-----"
            self.private_row.set(
                "Encrypted file present" if encrypted else "File present, encryption header missing",
                "ok" if encrypted else "bad",
            )
        self.pass_row.set(
            "Present (value hidden)" if PASSPHRASE_PATH.is_file() else "Missing",
            "ok" if PASSPHRASE_PATH.is_file() else "warn",
        )
