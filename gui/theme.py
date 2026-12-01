"""Colors and fonts for SecureBoot Guardian."""

BG = "#0B1220"
SIDEBAR = "#08101C"
CARD = "#132033"
BORDER = "#1E3A5F"
ACCENT = "#22D3EE"
BLUE = "#2563EB"
BLUE_HOVER = "#1D4ED8"
GREEN = "#22C55E"
RED = "#F43F5E"
AMBER = "#F59E0B"
TEXT = "#E8EEF7"
MUTED = "#93A4B8"
OK_BG = "#102418"
BAD_BG = "#2A1218"

FONT = "Segoe UI"
MONO = "Consolas"


def boot_title(allowed: bool) -> str:
    return "BOOT ALLOWED" if allowed else "BOOT BLOCKED"
