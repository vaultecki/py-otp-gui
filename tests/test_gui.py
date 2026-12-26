"""Tests for the windows. They need a display and are skipped without one."""

import contextlib
import tkinter

import pytest

from vaultotp import extra_windows, main
from vaultotp.otp_class import OtpClass

URI = "otpauth://totp/Alpha:aaa@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Alpha"
PASSWORD = "correct horse"


@pytest.fixture
def start(monkeypatch):
    """Starts the app. Message boxes would block the tests, so they fail them."""
    try:
        tkinter.Tk().destroy()
    except tkinter.TclError:
        pytest.skip("no display available for Tk")

    def unexpected(title, message, **kwargs):
        pytest.fail(f"Unexpected message: {title}: {message}")

    for name in ("showerror", "showwarning", "showinfo"):
        monkeypatch.setattr(tkinter.messagebox, name, unexpected)

    apps = []

    def start_app():
        app = main.App()
        apps.append(app)
        app.update()
        return app

    yield start_app
    for app in apps:
        with contextlib.suppress(tkinter.TclError):  # already closed
            app.destroy()


def dialog(app):
    [window] = [w for w in app.winfo_children() if isinstance(w, tkinter.Toplevel)]
    return window


def test_first_start_asks_for_password_and_entry_survives_restart(start):
    app = start()
    window = dialog(app)
    assert isinstance(window, extra_windows.ChangePw)
    window.entry_password_1.insert(0, PASSWORD)
    window.entry_password_2.insert(0, PASSWORD)
    window.on_click_set()

    app.on_click_add()
    window = dialog(app)
    window.entry_text.insert(0, URI)
    window.on_click_add()
    assert list(app.otp_numbers) == [URI]
    app.on_closing()

    app = start()
    window = dialog(app)
    assert isinstance(window, extra_windows.PasswordWindow)
    assert app.otp_numbers == {}
    window.password_entry.insert(0, PASSWORD)
    window.send_password()
    assert list(app.otp_numbers) == [URI]


def test_new_vault_without_password_can_be_closed_and_nothing_can_be_added(start):
    app = start()
    dialog(app).destroy()
    app.on_click_add()
    assert isinstance(dialog(app), extra_windows.ChangePw)
    app.on_closing()
    assert OtpClass().needs_password


def test_vault_can_be_unlocked_after_closing_the_password_window(start):
    otp = OtpClass()
    otp.set_new_password(PASSWORD)
    otp.save()

    app = start()
    dialog(app).destroy()
    app.on_click_lock()
    window = dialog(app)
    assert isinstance(window, extra_windows.PasswordWindow)
    window.password_entry.insert(0, PASSWORD)
    window.send_password()
    assert app.otp.is_unlocked


def test_closing_creates_no_backup(start, isolated_config_dir):
    otp = OtpClass()
    otp.set_new_password(PASSWORD)
    otp.save()

    app = start()
    app.geometry("900x500")
    app.update()
    app.on_closing()
    assert not list(isolated_config_dir.glob("*.backup_*"))


def test_failed_save_undoes_the_change(start, monkeypatch):
    app = start()
    dialog(app).destroy()
    app.otp.set_new_password(PASSWORD)

    def fail():
        raise OSError("disk full")

    monkeypatch.setattr(app.otp.config, "save", fail)
    with pytest.raises(Exception, match="disk full"), app.saved_changes():
        app.otp.add_uri(URI)
    assert app.otp.decrypted_data == {}


def test_clipboard_is_only_cleared_if_unchanged(start, monkeypatch):
    app = start()
    # Not the real clipboard: it belongs to whoever runs the tests
    content = []
    monkeypatch.setattr(app, "clipboard_clear", content.clear)
    monkeypatch.setattr(app, "clipboard_append", content.append)
    monkeypatch.setattr(app, "clipboard_get", lambda: "".join(content))

    app.copy_text("123456", "Copied")
    app._auto_clear_clipboard()
    assert content == []

    app.copy_text("123456", "Copied")
    content[:] = ["something else"]
    app._auto_clear_clipboard()
    assert content == ["something else"]


def test_qr_window_opens(start):
    app = start()
    dialog(app).destroy()
    app.otp.set_new_password(PASSWORD)
    with app.saved_changes():
        app.otp.add_uri(URI)
    app.show_qr_code(URI)
    assert dialog(app).qr_photo.width() == 350


def test_buttons_stay_visible_in_a_small_window(start):
    app = start()
    dialog(app).destroy()
    app.geometry("820x220")
    app.update()
    button = app.lock_button
    assert button.winfo_rooty() + button.winfo_height() <= app.winfo_rooty() + app.winfo_height()
