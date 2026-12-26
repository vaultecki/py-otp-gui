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

Please read the [risks and limitations](#risks-and-limitations) before you rely on it.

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

## Risks and limitations

**This project has not been independently audited** and comes without any warranty.

You can lose access:

- **There is no password recovery.** Without the password, the entries are lost. Keep the recovery codes of your accounts somewhere else.
- **The automatic backups are in the same folder as the vault.** They don't help if the disk fails, so copy the vault to another place too.
- **Don't open the app twice at the same time.** The window that saves last overwrites the changes of the other one.

Others could get your codes:

- **The password is the only protection of a copied vault.** The app accepts 4 characters, but that can be guessed quickly. Use a long passphrase.
- **Exports are not encrypted.** The JSON file and saved QR codes contain your secrets in plain text. Delete them once you no longer need them.
- **Old backups keep their old password** and may contain deleted entries. If a password has become known, delete the backups made with it as well.
- **The vault doesn't lock itself.** Use **Lock Vault** or close the app when you leave the computer.
- **It can't protect against malware** on your computer while the vault is unlocked.
- Codes on the same computer as your passwords protect less than codes on a separate device.

What it can't do:

- **Only time-based codes (TOTP) are supported**, with any period and number of digits. Counter-based codes (HOTP) and Google Authenticator's export QR codes (`otpauth-migration://`) are not.
- **The clock of the computer must be right**, otherwise the codes are rejected.
- **There is no camera scanner.** QR codes are read from image files, for example a screenshot.
- **The downloads are not signed.** Windows may warn about an unknown publisher. The Flatpak is for x86_64 only. macOS is not tested.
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

See also [Risks and limitations](#risks-and-limitations).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the setup, tests, project structure and releases.

## License

Copyright 2025 ecki

Licensed under the [Apache License 2.0](LICENSE). The software comes without any warranty.

VaultOTP uses other open source software. [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) lists it
with its licenses and says where the downloads contain the license texts.
