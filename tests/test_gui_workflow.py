"""Drive the desktop UI against the real cryptographic backend."""

import subprocess
import sys
import time

from src.paths import FIRMWARE_PATH, PASSPHRASE_PATH, PRIVATE_KEY_PATH, ROOT, SIGNATURE_PATH


def _texts(widget) -> list[str]:
    found = []
    try:
        found.append(str(widget.cget("text")))
    except Exception:
        pass
    for child in widget.winfo_children():
        found.extend(_texts(child))
    return found


def test_gui_pages_and_cryptography(monkeypatch, tmp_path):
    import gui.firmware_management as firmware_ui
    import gui.verification as verify_ui
    from gui.main_window import MainWindow

    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x01\x02imported-firmware")

    def choose_file(**kwargs):
        title = kwargs.get("title", "").lower()
        if "signature" in title:
            return str(SIGNATURE_PATH)
        if "public" in title:
            return str(FIRMWARE_PATH)
        if "import" in title:
            return str(sample)
        return str(FIRMWARE_PATH)

    monkeypatch.setattr(firmware_ui.filedialog, "askopenfilename", choose_file)
    monkeypatch.setattr(verify_ui.filedialog, "askopenfilename", choose_file)

    app = MainWindow()
    app.sync_tasks = True
    app.withdraw()
    app.confirm = lambda *_args, **_kwargs: True
    try:
        app.update()
        for key, button in app.nav_buttons.items():
            button.invoke()
            app.update()
            assert app.current == key

        app.pages["keys"].generate_button.invoke()
        app.pages["firmware"].generate_button.invoke()
        app.pages["firmware"].sign_button.invoke()
        app.pages["verify"].verify_button.invoke()
        assert app.pages["verify"].result_label.cget("text") == "BOOT ALLOWED"
        assert app.last_result.allowed is True

        app.pages["attack"].create_button.invoke()
        app.pages["attack"].tamper_button.invoke()
        assert "Integrity failure detected" in app.pages["attack"].detail.cget("text")
        app.pages["attack"].verify_button.invoke()
        assert app.pages["attack"].result_label.cget("text") == "BOOT BLOCKED"
        assert app.last_result.allowed is False

        app.pages["verify"].wrong_key_button.invoke()
        assert app.last_result.allowed is False
        assert any("untrusted_public.pem" in stage for stage in app.last_result.stages)

        app.pages["verify"].missing_button.invoke()
        assert app.last_result.allowed is False
        assert any("not found" in stage for stage in app.last_result.stages)

        app.pages["verify"].corrupt_button.invoke()
        assert app.last_result.allowed is False
        assert SIGNATURE_PATH.is_file()

        app.pages["verify"].firmware_browse.invoke()
        app.pages["verify"].signature_browse.invoke()
        app.pages["firmware"].import_button.invoke()
        assert app.pages["firmware"].active.name == "imported.bin"

        app.pages["logs"].refresh_button.invoke()
        log_text = app.pages["logs"].viewer.get("1.0", "end")
        assert "BOOT ALLOWED" in log_text
        assert "BOOT HALTED" in log_text

        secret = PASSPHRASE_PATH.read_text(encoding="utf-8").strip()
        pem_body = PRIVATE_KEY_PATH.read_text(encoding="ascii").splitlines()[1]
        blob = "\n".join(_texts(app))
        assert secret not in blob
        assert pem_body not in blob

        app.show("dashboard")
        dash = app.pages["dashboard"]
        assert dash.integrity.value.cget("text") == "Blocked"
        dash.keys_button.invoke()
        dash.firmware_button.invoke()
        dash.sign_button.invoke()
        dash.verify_button.invoke()
        assert app.pages["verify"].result_label.cget("text") == "BOOT ALLOWED"
        dash.attack_button.invoke()
        assert app.current == "attack"
    finally:
        app.destroy()


def test_gui_process_launches():
    proc = subprocess.Popen([sys.executable, str(ROOT / "app.py")], cwd=ROOT)
    try:
        time.sleep(2)
        assert proc.poll() is None
    finally:
        proc.terminate()
        proc.wait(timeout=15)
