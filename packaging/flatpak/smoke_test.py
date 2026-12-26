# Copyright 2025 ecki
# SPDX-License-Identifier: Apache-2.0

"""
Checks the finished Flatpak from the inside; run by smoke_test.sh.

Opens the real GUI once, reads a QR code image and saves an encrypted vault. The vault is
only saved in a temporary folder, a real one is never touched.
"""

import os
import tempfile
from importlib.metadata import distributions, version
from pathlib import Path

import vaultotp
from vaultotp import config_manager, main, otp_class, qr_generator, service

# Make sure to test the installed package and not a source folder.
assert vaultotp.__file__.startswith("/app/"), vaultotp.__file__
print("Version:", version("vaultotp"))

# Everything that is bundled must come with its license text.
components = [d for d in distributions() if str(d.locate_file("")).startswith("/app/")]
for dist in components:
    files = [f.name.lower() for f in dist.files or [] if ".dist-info" in str(f)]
    assert any("license" in f or "copying" in f for f in files), dist.metadata["Name"]
for name in ("tcl", "tk"):
    assert Path("/app/share/licenses", os.environ["FLATPAK_ID"], name, "license.terms").is_file()
print("Licenses: OK,", len(components), "Python packages")

# The vault's folder must come from the host, otherwise it is gone after closing the app.
vault_folder = config_manager.ConfigManager._get_config_path("ThaOTP")
mounts = [line.split()[4] for line in Path("/proc/self/mountinfo").read_text().splitlines()]
assert str(vault_folder) in mounts, f"{vault_folder} is not persistent"
print("Vault folder: OK,", vault_folder)

URI = "otpauth://totp/Test:user?secret=JBSWY3DPEHPK3PXP&issuer=Test"

with tempfile.TemporaryDirectory() as temp:
    config_manager.ConfigManager._get_config_path = staticmethod(  # type: ignore[method-assign]
        lambda app_name: Path(temp)
    )

    app = main.App()
    app.update()
    print("GUI: OK, Tk", app.tk.call("info", "patchlevel"))

    image = Path(temp, "qr.png")
    assert qr_generator.QRGenerator.save_qr_to_file(URI, str(image))
    app.otp.set_new_password("password")
    with app.saved_changes():
        app.otp.add_uri(service.read_uri_from_qr_image(str(image)))
    app.on_closing()

    vault = otp_class.OtpClass()
    vault.unlock_with_password("password")
    assert len(vault.gen_otp_number(URI)) == 6
print("Vault: OK")
