"""Application shell: sidebar, page host, and background tasks."""

import threading

import customtkinter as ctk

from gui.about import AboutPage
from gui.attack_simulation import AttackPage
from gui.components import ask_confirm
from gui.dashboard import DashboardPage
from gui.firmware_management import FirmwarePage
from gui.key_management import KeyPage
from gui.security_logs import LogsPage
from gui.theme import ACCENT, BG, BLUE, BORDER, FONT, MUTED, SIDEBAR, TEXT
from gui.verification import VerifyPage

NAV = (
    ("dashboard", "Dashboard"),
    ("keys", "Key Management"),
    ("firmware", "Firmware"),
    ("verify", "Secure Boot"),
    ("attack", "Attack Simulation"),
    ("logs", "Security Logs"),
    ("about", "About Project"),
)


class MainWindow(ctk.CTk):
    def __init__(self):
        super().__init__()
        ctk.set_appearance_mode("dark")
        self.title("SECUREBOOT GUARDIAN")
        self.geometry("1200x760")
        self.minsize(1040, 680)
        self.configure(fg_color=BG)
        self.sync_tasks = False
        self.busy = False
        self.current = "dashboard"
        self.last_result = None

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self._build_sidebar()
        self.content = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        self.content.grid(row=0, column=1, sticky="nsew", padx=(8, 16), pady=(12, 0))
        self.content.grid_columnconfigure(0, weight=1)
        self.content.grid_rowconfigure(1, weight=1)

        self.banner = ctk.CTkLabel(self.content, text="", anchor="w", text_color=ACCENT, font=(FONT, 12), height=22)
        self.banner.grid(row=0, column=0, sticky="ew", pady=(0, 4))

        self.host = ctk.CTkFrame(self.content, fg_color="transparent")
        self.host.grid(row=1, column=0, sticky="nsew")
        self.host.grid_columnconfigure(0, weight=1)
        self.host.grid_rowconfigure(0, weight=1)

        self.pages = {
            "dashboard": DashboardPage(self.host, self),
            "keys": KeyPage(self.host, self),
            "firmware": FirmwarePage(self.host, self),
            "verify": VerifyPage(self.host, self),
            "attack": AttackPage(self.host, self),
            "logs": LogsPage(self.host, self),
            "about": AboutPage(self.host, self),
        }
        for page in self.pages.values():
            page.configure(width=960, height=620, scrollbar_button_color=BORDER, scrollbar_fg_color=BG)
            page.grid(row=0, column=0, sticky="nsew")

        bar = ctk.CTkFrame(self, fg_color=SIDEBAR, corner_radius=0, height=28)
        bar.grid(row=1, column=1, sticky="ew", padx=(8, 16), pady=(6, 10))
        self.status = ctk.CTkLabel(bar, text="Ready", text_color=MUTED, font=(FONT, 12), anchor="w")
        self.status.pack(side="left", padx=10)
        self.progress = ctk.CTkProgressBar(bar, mode="indeterminate", height=6, width=160, progress_color=ACCENT)
        self.progress.pack(side="right", padx=10, pady=8)
        self.progress.pack_forget()

        self.show("dashboard")

    def _build_sidebar(self) -> None:
        side = ctk.CTkFrame(self, fg_color=SIDEBAR, corner_radius=0, width=230)
        side.grid(row=0, column=0, rowspan=2, sticky="nsew")
        side.grid_propagate(False)
        mark = ctk.CTkFrame(side, width=42, height=42, corner_radius=10, fg_color=BLUE)
        mark.pack(anchor="w", padx=18, pady=(18, 0))
        mark.pack_propagate(False)
        ctk.CTkLabel(mark, text="SG", font=(FONT, 14, "bold"), text_color="white").place(relx=0.5, rely=0.5, anchor="center")
        ctk.CTkLabel(side, text="SECUREBOOT GUARDIAN", font=(FONT, 13, "bold"), text_color=TEXT, anchor="w").pack(fill="x", padx=18, pady=(10, 0))
        ctk.CTkLabel(side, text="Cryptographic Firmware\nVerification System", font=(FONT, 11), text_color=MUTED, justify="left", anchor="w").pack(fill="x", padx=18, pady=(2, 16))

        self.nav_buttons = {}
        for key, label in NAV:
            button = ctk.CTkButton(
                side, text=label, anchor="w", height=36, corner_radius=8,
                fg_color="transparent", hover_color="#122033", text_color=TEXT,
                font=(FONT, 13), command=lambda name=key: self.show(name),
            )
            button.pack(fill="x", padx=12, pady=2)
            self.nav_buttons[key] = button

    def show(self, name: str) -> None:
        self.current = name
        for key, page in self.pages.items():
            if key == name:
                page.grid()
                page.refresh()
            else:
                page.grid_remove()
        for key, button in self.nav_buttons.items():
            selected = key == name
            button.configure(
                fg_color="#123044" if selected else "transparent",
                text_color=ACCENT if selected else TEXT,
                border_width=1 if selected else 0,
                border_color=BORDER if selected else SIDEBAR,
            )

    def confirm(self, title: str, message: str) -> bool:
        return ask_confirm(self, title, message)

    def notify(self, text: str, *, error: bool = False, ok: bool = False) -> None:
        color = "#F43F5E" if error else "#22C55E" if ok else ACCENT
        self.banner.configure(text=text, text_color=color)
        if self.current in self.pages:
            self.pages[self.current].refresh()
        if self.current != "dashboard":
            self.pages["dashboard"].refresh()

    def task(self, message: str, fn, on_ok) -> None:
        if self.busy:
            return
        self.busy = True
        self.status.configure(text=message)
        self.progress.pack(side="right", padx=10, pady=8)
        self.progress.start()

        def idle() -> None:
            self.busy = False
            self.progress.stop()
            self.progress.pack_forget()
            self.status.configure(text="Ready")

        def succeed(value) -> None:
            idle()
            on_ok(value)

        def fail(exc: Exception) -> None:
            idle()
            self.notify(str(exc), error=True)

        if self.sync_tasks:
            try:
                value = fn()
            except Exception as exc:
                fail(exc)
                return
            succeed(value)
            return

        def work() -> None:
            try:
                value = fn()
            except Exception as exc:
                self.after(0, lambda e=exc: fail(e))
                return
            self.after(0, lambda v=value: succeed(v))

        threading.Thread(target=work, daemon=True).start()
