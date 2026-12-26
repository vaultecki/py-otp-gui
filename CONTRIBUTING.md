# Contributing

Contributions are welcome. Please make sure the checks pass and describe security-relevant changes.

## Setup

```bash
pip install -e ".[dev]"
pre-commit install --hook-type pre-commit --hook-type pre-push
python main.py
```

Ruff and mypy then run on every commit and the tests on every push. To run them yourself:

```bash
ruff check .
mypy .
pytest
```

The tests never touch your own vault. Those for the windows (`tests/test_gui.py`) open them for a
moment and are skipped without a display.

## Project structure

```
main.py                 starts the app from a source checkout
vaultotp/
  main.py               main window
  extra_windows.py      dialogs
  otp_class.py          the vault: entries, encryption, codes, import and export
  config_manager.py     reads and writes the config file
  crypt_utils.py        key derivation and encryption
  qr_generator.py       creates QR codes
  service.py            reads QR codes
  exceptions.py         errors with messages for the user
tests/
packaging/              logo, Windows and Flatpak builds, license collection
```

The app icon is `packaging/icon/icon.svg` (`icon-small.svg` for 16 to 32 px). The PNG and ICO files
and `vaultotp/icon.png` (128 px) are created from them.

## Releases

1. Set the new version in `pyproject.toml` and add it to the top of the releases in
   `packaging/flatpak/io.github.vaultecki.VaultOTP.metainfo.xml`.
2. Merge to `main`, then tag and push:

   ```bash
   git tag v0.2.0
   git push origin v0.2.0
   ```

[`release.yml`](.github/workflows/release.yml) builds the Windows exe and the Flatpak, starts both
once, and publishes them as a GitHub release. It stops if the versions and the tag differ. Pull
requests that change the packaging run the same builds without publishing anything.

If a dependency changes, update `pyproject.toml`, `packaging/flatpak/requirements-minimal.txt` and
`THIRD-PARTY-NOTICES.md`.
