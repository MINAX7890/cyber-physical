"""Shared cards, status rows, and dialogs."""

import customtkinter as ctk

from gui.theme import ACCENT, AMBER, BLUE, BLUE_HOVER, BORDER, CARD, FONT, GREEN, MUTED, RED, TEXT


class Card(ctk.CTkFrame):
    def __init__(self, master, title: str | None = None, **kwargs):
        super().__init__(
            master, fg_color=CARD, corner_radius=12, border_width=1, border_color=BORDER, **kwargs
        )
        if title:
            ctk.CTkLabel(
                self, text=title, font=(FONT, 13, "bold"), text_color=TEXT, anchor="w"
            ).pack(anchor="w", padx=16, pady=(12, 2))


class StatusRow(ctk.CTkFrame):
    def __init__(self, master, label: str):
        super().__init__(master, fg_color="transparent")
        self.dot = ctk.CTkLabel(self, text="●", width=16, text_color=MUTED, font=(FONT, 12))
        self.dot.pack(side="left")
        ctk.CTkLabel(self, text=label, text_color=MUTED, font=(FONT, 12), width=150, anchor="w").pack(side="left")
        self.value = ctk.CTkLabel(self, text="—", text_color=TEXT, font=(FONT, 12), anchor="w")
        self.value.pack(side="left", fill="x", expand=True)

    def set(self, text: str, kind: str = "muted") -> None:
        colors = {"ok": GREEN, "bad": RED, "warn": AMBER, "info": ACCENT, "muted": MUTED}
        self.value.configure(text=text, text_color=TEXT)
        self.dot.configure(text_color=colors.get(kind, MUTED))


def page_title(parent, title: str, subtitle: str) -> None:
    ctk.CTkLabel(parent, text=title, font=(FONT, 22, "bold"), text_color=TEXT, anchor="w").pack(fill="x")
    ctk.CTkLabel(parent, text=subtitle, font=(FONT, 13), text_color=MUTED, anchor="w", wraplength=820, justify="left").pack(fill="x", pady=(2, 12))


def action_button(parent, text: str, command, primary: bool = True) -> ctk.CTkButton:
    if primary:
        return ctk.CTkButton(
            parent, text=text, command=command, height=36, corner_radius=8,
            fg_color=BLUE, hover_color=BLUE_HOVER, font=(FONT, 13),
        )
    return ctk.CTkButton(
        parent, text=text, command=command, height=36, corner_radius=8,
        fg_color="#1A2942", hover_color="#243656", border_width=1, border_color=BORDER,
        text_color=TEXT, font=(FONT, 13),
    )


def ask_confirm(parent, title: str, message: str) -> bool:
    dialog = ctk.CTkToplevel(parent)
    dialog.title(title)
    dialog.geometry("460x200")
    dialog.resizable(False, False)
    dialog.configure(fg_color="#0B1220")
    dialog.transient(parent)
    choice = {"ok": False}

    ctk.CTkLabel(dialog, text=title, font=(FONT, 16, "bold"), text_color=TEXT).pack(anchor="w", padx=22, pady=(18, 6))
    ctk.CTkLabel(dialog, text=message, wraplength=410, justify="left", text_color=MUTED, font=(FONT, 13)).pack(anchor="w", padx=22)
    row = ctk.CTkFrame(dialog, fg_color="transparent")
    row.pack(fill="x", padx=22, pady=18)

    def accept() -> None:
        choice["ok"] = True
        dialog.destroy()

    action_button(row, "Cancel", dialog.destroy, primary=False).pack(side="right")
    action_button(row, "Continue", accept).pack(side="right", padx=(0, 8))
    dialog.grab_set()
    dialog.lift()
    parent.wait_window(dialog)
    return choice["ok"]


def fill_log(textbox: ctk.CTkTextbox, text: str) -> None:
    textbox.configure(state="normal")
    textbox.delete("1.0", "end")
    inner = textbox._textbox
    inner.tag_config("ok", foreground=GREEN)
    inner.tag_config("bad", foreground=RED)
    if not text.strip():
        textbox.insert("1.0", "No verification events yet.")
    else:
        for line in text.splitlines():
            upper = line.upper()
            tag = None
            if "BOOT ALLOWED" in upper or "SIGNATURE: OK" in upper:
                tag = "ok"
            elif any(token in upper for token in ("BOOT HALTED", "BOOT BLOCKED", "FAIL")):
                tag = "bad"
            textbox.insert("end", line + "\n", tag)
    textbox.configure(state="disabled")
