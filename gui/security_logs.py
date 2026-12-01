"""Read the bootloader security log. The log does not contain key material."""

import customtkinter as ctk

from gui.components import action_button, fill_log, page_title
from gui.theme import MONO, TEXT
from src.paths import SECURITY_LOG_PATH


class LogsPage(ctk.CTkScrollableFrame):
    def __init__(self, master, app):
        super().__init__(master, fg_color="transparent")
        self.app = app
        page_title(self, "Security Logs", "Verification events written by the bootloader, with timestamps. Successful lines are green and failures are red.")
        self.refresh_button = action_button(self, "Refresh log", self.refresh)
        self.refresh_button.pack(anchor="w", pady=(0, 8))
        self.viewer = ctk.CTkTextbox(self, height=460, font=(MONO, 12), fg_color="#0E1828", text_color=TEXT)
        self.viewer.pack(fill="both", expand=True)

    def refresh(self) -> None:
        text = ""
        if SECURITY_LOG_PATH.is_file():
            text = SECURITY_LOG_PATH.read_text(encoding="utf-8", errors="replace")
        fill_log(self.viewer, text)
