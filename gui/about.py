"""Project explanation for the demonstration."""

import customtkinter as ctk

from gui.components import Card, page_title
from gui.theme import FONT, MUTED, TEXT

SECTIONS = (
    ("Objectives", "Show that a device should run firmware only after a trusted key has signed it. A changed image, a wrong key, or a bad signature stops the boot."),
    ("Root of Trust", "keys/public_key.pem is the software Root of Trust. The bootloader trusts that public key and never loads the private key."),
    ("RSA", "The vendor key is RSA-2048 with public exponent 65537. The private key is an encrypted PKCS#8 PEM file. Its contents are not shown in this application."),
    ("SHA-256", "The firmware bytes are reduced to a 256-bit digest. The signature covers that digest. The bootloader computes the digest again from the file it loaded."),
    ("Digital signatures", "RSA-PSS with MGF1-SHA-256 and a 32-byte salt binds the digest to the private key. Verification needs only the public key."),
    ("Secure boot", "Load the public key, load the image, hash it, load the signature, verify RSA-PSS, then allow execution only when the check succeeds. Otherwise the boot is blocked."),
)


class AboutPage(ctk.CTkScrollableFrame):
    def __init__(self, master, app):
        super().__init__(master, fg_color="transparent")
        self.app = app
        page_title(self, "About Project", "Project 34 — Software Secure Boot and Root-of-Trust Simulation.")
        for title, body in SECTIONS:
            card = Card(self, title)
            card.pack(fill="x", pady=4)
            ctk.CTkLabel(card, text=body, text_color=MUTED, font=(FONT, 13), wraplength=800, justify="left", anchor="w").pack(anchor="w", padx=16, pady=(2, 12))
        ctk.CTkLabel(
            self,
            text="The command-line menu remains available with: python main.py",
            text_color=TEXT, font=(FONT, 12), anchor="w",
        ).pack(anchor="w", pady=8)

    def refresh(self) -> None:
        return
