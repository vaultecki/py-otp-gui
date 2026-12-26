<p align="center">
  <img src="packaging/icon/icon.svg" width="140" alt="VaultOTP logo: a keyhole inside a countdown ring">
</p>

# VaultOTP

[![CI](https://github.com/vaultecki/py-otp-gui/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/vaultecki/py-otp-gui/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/vaultecki/py-otp-gui)](https://github.com/vaultecki/py-otp-gui/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**Your two-factor codes on the desktop, in an encrypted vault. No network, no cloud, no account.**

**[Download for Windows or Linux](https://github.com/vaultecki/py-otp-gui/releases/latest)**

<img src="docs/images/main.png" width="660" alt="Main window with a list of five accounts and their current codes">

- Add accounts from a QR code image or an `otpauth://` link
- Search and sort, copy a code with one click; the clipboard is cleared after 30 seconds
- Show an entry as a QR code to move it to a phone
- Export and import as JSON
- Automatic backups of the five previous versions of the vault

## Installation

### Downloads

The [latest release](https://github.com/vaultecki/py-otp-gui/releases/latest) needs no Python:

- **Windows:** download the `.exe` and start it.
- **Linux:** download the `.flatpak` and install it:

  ```bash
  flatpak install --user VaultOTP.flatpak
  ```

### With Python

Python 3.12 or higher with Tkinter (on Debian and Ubuntu: `sudo apt install python3-tk`):

```bash
git clone https://github.com/vaultecki/py-otp-gui
cd py-otp-gui
pip install .
vaultotp
```

## Usage

1. **Choose a password** when the app starts for the first time.
2. **Add OTP URL** → pick a QR code image and click **Read QR Code**, or paste an `otpauth://totp/...` link → **Add OTP Entry**.
3. **Copy** puts the current code on the clipboard.

<img src="docs/images/add.png" width="440" alt="Dialog for adding an entry from an image or a link">

**Lock Vault** forgets the key and all entries until the password is entered again.

## Good to know

- **There is no password recovery.** Without the password, the entries are lost. Keep the recovery codes of your accounts somewhere else.
- **Exports are not encrypted.** The JSON file and saved QR codes contain your secrets in plain text. Delete them once you no longer need them.
- **Only time-based codes (TOTP) are supported**, with any period and number of digits. Counter-based codes (HOTP) and Google Authenticator's export QR codes (`otpauth-migration://`) are not.
- **There is no camera scanner.** QR codes are read from image files, for example a screenshot.
- **The Flatpak only sees** the desktop, documents, downloads and pictures folders. To allow more:

  ```bash
  flatpak override --user --filesystem=home io.github.vaultecki.VaultOTP
  ```

## Where the vault is stored

| System | File |
|---|---|
| Windows | `%LOCALAPPDATA%\ThaOTP\config.json` |
| Linux (including the Flatpak) and macOS | `~/.config/ThaOTP/config.json` |

"ThaOTP" is the app's former name; it is kept so that existing vaults are still found.

**Restoring a backup:** the previous versions are next to it as `config.json.backup_<date>_<time>`.
Close the app, rename `config.json`, and rename the backup to `config.json`. A backup opens with
the password that was set when it was made.

## Security

- Entries are encrypted with NaCl SecretBox (XSalsa20-Poly1305). The key is derived from your password with Argon2i and a random salt.
- Not hidden: that you use the app, and roughly how much is stored.
- The vault, its backups, exports and saved QR codes are only readable by your user account (Linux and macOS).
- The clipboard is cleared after 30 seconds, when locking and when closing the app. Clipboard managers may keep their own history.
- While the vault is unlocked, the secrets are in memory. Locking overwrites the key, but Python can't reliably erase the decrypted entries; traces may remain until the memory is reused.
- Codes on the same computer as your passwords protect less than codes on a separate device.

**This project has not been independently audited.**

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the setup, tests, project structure and releases.

## License

Copyright 2025 ecki

Licensed under the [Apache License 2.0](LICENSE). The software comes without any warranty.

VaultOTP uses other open source software. [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) lists it
with its licenses and says where the downloads contain the license texts.
