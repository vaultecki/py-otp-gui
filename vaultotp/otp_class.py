# Copyright 2025 ecki
# SPDX-License-Identifier: Apache-2.0

"""
OTP Class Module - Manages encrypted OTP entries with password protection.

This module provides secure storage and retrieval of OTP (One-Time Password) entries
with encryption, password protection, and automatic backup functionality.
"""

import json
import logging
import shutil
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from urllib.parse import unquote, urlsplit

import nacl.exceptions
import pyotp

from vaultotp import config_manager, crypt_utils, exceptions

logger = logging.getLogger(__name__)

# Constants
MIN_PASSWORD_LENGTH = 4
MAX_BACKUP_FILES = 5


class SortOrder(Enum):
    """Sorting options for OTP entries."""
    NAME_ASC = "name_asc"
    NAME_DESC = "name_desc"
    DATE_ASC = "date_asc"
    DATE_DESC = "date_desc"


@dataclass
class OtpEntry:
    """Represents a single OTP entry with URI and creation timestamp."""
    uri: str
    created_at: float = field(default_factory=time.time)

    @property
    def name(self) -> str:
        """Extract name from URI for display."""
        try:
            parsed = pyotp.parse_uri(self.uri)
            return parsed.name if hasattr(parsed, 'name') else self._extract_name_from_uri()
        except Exception:
            return self._extract_name_from_uri()

    @property
    def label(self) -> str:
        """Name including the issuer, to tell accounts with the same user name apart."""
        try:
            issuer = pyotp.parse_uri(self.uri).issuer
        except Exception:
            issuer = None
        name = self.name
        if not issuer or name.lower().startswith(issuer.lower()):
            return name
        return f"{issuer} ({name})"

    def _extract_name_from_uri(self) -> str:
        """Fallback name extraction from URI."""
        try:
            path = urlsplit(self.uri).path
        except ValueError:
            path = ""
        return unquote(path.lstrip("/")) or "Unknown"


def parse_totp(uri: str) -> pyotp.TOTP:
    """
    Parse a URI and make sure that codes can be generated from it.

    Raises:
        UriError: If the URI is invalid or not time-based
    """
    try:
        otp = pyotp.parse_uri(uri)
        if isinstance(otp, pyotp.TOTP):
            otp.at(0)  # fails if the secret is not valid Base32
            return otp
    except Exception as e:
        raise exceptions.UriError(f"Invalid OTP URI: {e}") from e
    raise exceptions.UriError("Only time-based entries (otpauth://totp/...) are supported")


class OtpClass:
    """
    Manages encrypted OTP entries with password protection.

    Features:
    - Secure password-based encryption using NaCl
    - Automatic backup before saving
    - Comprehensive error handling
    - Import/Export functionality
    - Search and sorting capabilities
    - Batch OTP generation
    """

    def __init__(self) -> None:
        """Initialize the OTP manager."""
        logger.info("Initializing OTP class")
        # bytearray so it can be zeroed in place on lock/clear; nacl needs
        # plain `bytes`, so callers convert transiently via bytes(self.key)
        self.key: bytearray | None = None
        self.is_unlocked: bool = False
        self.decrypted_data: dict[str, OtpEntry] = {}
        self._totp_cache: dict[str, pyotp.TOTP] = {}  # parsed URIs
        self.config = config_manager.ConfigManager()
        self._initialize_vault()

    @property
    def needs_password(self) -> bool:
        """Whether this is a new vault. Nothing can be saved until a password is set."""
        return self.is_unlocked and self.key is None

    def _initialize_vault(self) -> None:
        """
        Prepare a new vault or mark the existing one as locked.

        Without encrypted data there is nothing a password could be checked
        against, so the vault counts as new and needs a password to be set.
        """
        logger.debug("Initializing vault")
        if self.config.get("encrypted"):
            if not self.config.get("salt"):
                raise exceptions.ConfigFileError(
                    "The config file is damaged: the salt is missing, so the vault "
                    "can't be decrypted. Please restore a backup."
                )
            logger.debug("Vault already exists - password required")
            self.is_unlocked = False
            return

        logger.info("Creating new vault - no password set yet")
        self.is_unlocked = True
        if not self.config.get("salt"):
            self.config.set("salt", crypt_utils.CryptoUtils.encode_base64(
                crypt_utils.CryptoUtils.generate_salt()
            ))

    def unlock_with_password(self, password: str) -> None:
        """
        Unlock the vault with the provided password.

        Args:
            password: User password to decrypt the vault

        Raises:
            InvalidPasswordError: If password is incorrect or empty
            ConfigFileError: If config file is corrupted
        """
        logger.info("Attempting to unlock vault")

        if not password:
            raise exceptions.InvalidPasswordError("The password must not be empty")

        try:
            salt = crypt_utils.CryptoUtils.decode_base64(self.config.get("salt"))
            self.key = bytearray(crypt_utils.CryptoUtils.derive_key(password, salt))
            self._decrypt()
        except Exception:
            # Clear sensitive data on failure
            self._clear_sensitive_data()
            raise

    def set_new_password(self, password: str) -> None:
        """
        Set a new password for the vault.

        The vault must be unlocked before changing the password.

        Args:
            password: New password to use (minimum 4 characters)

        Raises:
            ValueError: If password is too short
            InvalidPasswordError: If vault is locked
        """
        logger.info("Setting new password")

        if not password or len(password) < MIN_PASSWORD_LENGTH:
            raise ValueError(
                f"The password must be at least {MIN_PASSWORD_LENGTH} characters long"
            )

        if not self.is_unlocked:
            raise exceptions.InvalidPasswordError(
                "The vault must be unlocked to change the password"
            )

        salt = crypt_utils.CryptoUtils.decode_base64(self.config.get("salt"))
        self.key = bytearray(crypt_utils.CryptoUtils.derive_key(password, salt))

        logger.info("Password updated successfully")

    def _decrypt(self) -> None:
        """
        Decrypt the stored data using the current key.

        Raises:
            InvalidPasswordError: If decryption fails due to wrong password
            ConfigFileError: If data is corrupted
        """
        logger.debug("Attempting to decrypt data")

        if not self.key:
            logger.warning("No key available for decryption")
            return

        encrypted_data = self.config.get("encrypted")
        if not encrypted_data:
            logger.info("No encrypted data found, starting with empty vault")
            self.is_unlocked = True
            return

        try:
            encrypted = crypt_utils.CryptoUtils.decode_base64(encrypted_data)
            decrypted_bytes = crypt_utils.CryptoUtils.decrypt(encrypted, bytes(self.key))
            raw_data = json.loads(decrypted_bytes)

            self.decrypted_data = {
                uri: OtpEntry(**data) for uri, data in raw_data.items()
            }

            self.is_unlocked = True
            logger.info(f"Decryption successful. Loaded {len(self.decrypted_data)} entries")

        except nacl.exceptions.CryptoError as e:
            logger.error(f"Decryption failed: {e}")
            raise exceptions.InvalidPasswordError(
                "Decryption failed. The password is probably wrong."
            ) from e
        except (ValueError, TypeError, AttributeError) as e:
            logger.error(f"Data parsing failed: {e}")
            raise exceptions.ConfigFileError(
                f"The config file seems to be damaged: {e}"
            ) from e

    def save(self) -> None:
        """
        Save encrypted data to config file with automatic backup.

        Creates a timestamped backup before saving and manages backup rotation.

        Raises:
            InvalidPasswordError: If no password has been set yet
            ConfigFileError: If saving fails
        """
        logger.info("Saving vault data")

        if not self.is_unlocked:
            logger.warning("Cannot save while vault is locked")
            return

        if self.key is None:
            raise exceptions.InvalidPasswordError("Please set a password first")

        previous = self.config.get("encrypted")
        try:
            # Encrypt an empty vault too: without encrypted data, any password
            # would be accepted the next time
            data_to_save = {
                uri: asdict(entry) for uri, entry in self.decrypted_data.items()
            }
            encrypted_string = self._encrypt_data(json.dumps(data_to_save, indent=2))

            # Create backup before saving
            self._create_backup()

            self.config.set("encrypted", encrypted_string)
            self.config.save()
            logger.info(f"Saved {len(self.decrypted_data)} entries successfully")

            # Clean up old backups
            self._rotate_backups()

        except OSError as e:
            logger.error(f"Error writing config to file: {e}")
            # Otherwise saving a setting later would write these changes after all
            self.config.set("encrypted", previous)
            raise exceptions.ConfigFileError(f"Saving failed: {e}") from e

    def _create_backup(self) -> None:
        """
        Create a timestamped backup of the current config file.

        Backup format: config.json.backup_YYYYMMDD_HHMMSS_ffffff
        """
        try:
            if not self.config.config_file.exists():
                logger.debug("No config file to backup")
                return

            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
            backup_file = self.config.config_file.with_name(
                self.config.config_file.name + f".backup_{timestamp}"
            )

            shutil.copy2(self.config.config_file, backup_file)
            try:
                # copy2 preserves the source file's mode, but set it explicitly
                # so backups stay owner-only regardless
                backup_file.chmod(0o600)
            except OSError as e:
                logger.warning(f"Could not set backup file permissions: {e}")
            logger.info(f"Backup created: {backup_file}")

        except Exception as e:
            logger.warning(f"Backup creation failed: {e}")
            # Don't fail the save operation if backup fails

    def _rotate_backups(self) -> None:
        """
        Keep only the most recent backup files.

        Deletes old backups if more than MAX_BACKUP_FILES exist.
        """
        try:
            backup_dir = self.config.config_file.parent
            backup_prefix = self.config.config_file.name + ".backup_"

            # Find all backup files
            backups = [
                f for f in backup_dir.iterdir() if f.name.startswith(backup_prefix)
            ]

            # The timestamp in the name sorts chronologically (newest first)
            backups.sort(key=lambda f: f.name, reverse=True)

            # Delete old backups
            for old_backup in backups[MAX_BACKUP_FILES:]:
                try:
                    old_backup.unlink()
                    logger.debug(f"Deleted old backup: {old_backup}")
                except OSError as e:
                    logger.warning(f"Could not delete old backup {old_backup}: {e}")

        except Exception as e:
            logger.warning(f"Backup rotation failed: {e}")

    def _encrypt_data(self, data_to_encrypt: str) -> str:
        """
        Encrypt data using the current key.

        Args:
            data_to_encrypt: String data to encrypt

        Returns:
            Base64 encoded encrypted data

        Raises:
            ValueError: If no key is available
        """
        if not self.key:
            raise ValueError("No encryption key available")

        encrypted_bytes = crypt_utils.CryptoUtils.encrypt(
            data_to_encrypt.encode("utf-8"), bytes(self.key)
        )
        return crypt_utils.CryptoUtils.encode_base64(encrypted_bytes)

    def add_uri(self, uri: str, date: float | None = None) -> None:
        """
        Add a new OTP URI to the vault.

        Args:
            uri: OTP URI to add (e.g., otpauth://totp/...)
            date: Optional creation timestamp (defaults to current time)

        Raises:
            UriError: If URI is invalid or already exists
            InvalidPasswordError: If vault is locked
        """
        if date is None:
            date = time.time()

        logger.debug(f"Adding URI (length: {len(uri)})")

        if not self.is_unlocked:
            raise exceptions.InvalidPasswordError("The vault must be unlocked")

        uri = uri.strip()
        if not uri:
            raise exceptions.UriError("The URI must not be empty")

        if uri in self.decrypted_data:
            raise exceptions.UriError("This entry already exists")

        parse_totp(uri)

        entry = OtpEntry(uri=uri, created_at=date)
        self.decrypted_data[uri] = entry
        logger.info("Successfully added OTP entry")

    def gen_otp_number(self, uri: str, date: float | None = None) -> str:
        """
        Generate OTP code for given URI.

        Args:
            uri: OTP URI to generate code for
            date: Optional timestamp for code generation (defaults to current time)

        Returns:
            OTP code or "-1" if URI not found or error occurs
        """
        if date is None:
            date = time.time()

        if uri not in self.decrypted_data:
            logger.warning("URI not found for OTP generation")
            return "-1"

        try:
            # Only the parsed URI is cached, never the code: how long a code is
            # valid depends on the clock and on the period of the entry
            if uri not in self._totp_cache:
                self._totp_cache[uri] = parse_totp(uri)
            return self._totp_cache[uri].at(int(date))
        except Exception as e:
            logger.error(f"Error generating OTP: {e}")
            return "-1"

    def gen_otp_batch(
        self, uris: list[str] | None = None, date: float | None = None
    ) -> dict[str, str]:
        """
        Generate OTP codes for multiple URIs at once (batch operation).

        Args:
            uris: List of URIs to generate codes for (None = all URIs)
            date: Optional timestamp for code generation

        Returns:
            Dictionary mapping URI to OTP code
        """
        if date is None:
            date = time.time()

        if uris is None:
            uris = list(self.decrypted_data.keys())

        logger.debug(f"Generating OTP batch for {len(uris)} entries")

        results = {}
        for uri in uris:
            results[uri] = self.gen_otp_number(uri, date)

        return results

    def search(self, query: str) -> list[str]:
        """
        Search for OTP entries by name or issuer.

        Args:
            query: Search query (case-insensitive)

        Returns:
            List of matching URIs
        """
        if not query:
            return list(self.decrypted_data.keys())

        query_lower = query.lower()
        results = []

        for uri, entry in self.decrypted_data.items():
            # Not in the whole URI: "totp" or "secret" would match every entry
            if query_lower in entry.label.lower():
                results.append(uri)

        logger.debug(f"Search found {len(results)} results")
        return results

    def get_sorted_uris(
        self, sort_by: SortOrder = SortOrder.NAME_ASC, query: str = ""
    ) -> list[str]:
        """
        Get sorted list of URIs.

        Args:
            sort_by: Sort order (name or date, ascending or descending)
            query: Only include entries that match this search query

        Returns:
            Sorted list of URIs
        """
        entries_with_uri = [(uri, self.decrypted_data[uri]) for uri in self.search(query)]

        if sort_by == SortOrder.NAME_ASC:
            entries_with_uri.sort(key=lambda x: x[1].label.lower())
        elif sort_by == SortOrder.NAME_DESC:
            entries_with_uri.sort(key=lambda x: x[1].label.lower(), reverse=True)
        elif sort_by == SortOrder.DATE_ASC:
            entries_with_uri.sort(key=lambda x: x[1].created_at)
        elif sort_by == SortOrder.DATE_DESC:
            entries_with_uri.sort(key=lambda x: x[1].created_at, reverse=True)

        return [uri for uri, _ in entries_with_uri]

    def export_to_json(self, filepath: str, include_metadata: bool = True) -> None:
        """
        Export OTP entries to JSON file (unencrypted).

        Args:
            filepath: Path to export file
            include_metadata: Include creation timestamps

        Raises:
            InvalidPasswordError: If vault is locked
            IOError: If file cannot be written
        """
        if not self.is_unlocked:
            raise exceptions.InvalidPasswordError("The vault must be unlocked")

        logger.info(f"Exporting {len(self.decrypted_data)} entries to {filepath}")

        try:
            export_data = {}
            for uri, entry in self.decrypted_data.items():
                if include_metadata:
                    export_data[uri] = asdict(entry)
                else:
                    export_data[uri] = {"uri": uri}

            export_path = Path(filepath)
            # Exported data is plaintext, so make it owner-only before writing
            export_path.touch(mode=0o600)
            try:
                export_path.chmod(0o600)
            except OSError as e:
                logger.warning(f"Could not set export file permissions: {e}")

            with export_path.open('w', encoding='utf-8') as f:
                json.dump(export_data, f, indent=2, ensure_ascii=False)

            logger.info(f"Export successful: {filepath}")

        except OSError as e:
            logger.error(f"Export failed: {e}")
            raise

    def import_from_json(self, filepath: str, skip_duplicates: bool = True) -> tuple[int, int]:
        """
        Import OTP entries from JSON file.

        Args:
            filepath: Path to import file
            skip_duplicates: Skip entries that already exist

        Returns:
            Tuple of (imported_count, skipped_count)

        Raises:
            InvalidPasswordError: If vault is locked
            IOError: If file cannot be read
            ValueError: If JSON is invalid
        """
        if not self.is_unlocked:
            raise exceptions.InvalidPasswordError("The vault must be unlocked")

        logger.info(f"Importing from {filepath}")

        try:
            with Path(filepath).open(encoding='utf-8') as f:
                import_data = json.load(f)

            if not isinstance(import_data, dict):
                raise ValueError("the file is not a VaultOTP export")

            imported = 0
            skipped = 0

            for uri, data in import_data.items():
                if uri in self.decrypted_data and skip_duplicates:
                    skipped += 1
                    continue

                try:
                    parse_totp(uri)

                    # Create entry with imported or current timestamp
                    created_at = float(data.get('created_at', time.time()))
                    time.localtime(created_at)  # fails if it can't be displayed
                    entry = OtpEntry(uri=uri, created_at=created_at)
                    self.decrypted_data[uri] = entry
                    imported += 1

                except Exception as e:
                    logger.warning(f"Skipped invalid entry: {e}")
                    skipped += 1

            logger.info(f"Import complete: {imported} imported, {skipped} skipped")
            return imported, skipped

        except (OSError, json.JSONDecodeError) as e:
            logger.error(f"Import failed: {e}")
            raise

    def get_entry(self, uri: str) -> OtpEntry | None:
        """
        Get OTP entry by URI.

        Args:
            uri: URI to look up

        Returns:
            OtpEntry if found, None otherwise
        """
        return self.decrypted_data.get(uri)

    def get_uri_list(self) -> list[str]:
        """
        Get sorted list of all URIs.

        Returns:
            List of URIs sorted alphabetically
        """
        return sorted(self.decrypted_data.keys())

    def get_uri(self):
        """
        Get URIs as dict_keys object.

        Returns:
            Dictionary keys view of URIs

        Note:
            Consider using get_uri_list() for a sorted list instead.
        """
        return self.decrypted_data.keys()

    def delete_uri(self, uri: str) -> bool:
        """
        Delete an OTP entry.

        Args:
            uri: URI to delete

        Returns:
            True if deleted, False if not found
        """
        logger.debug("Attempting to delete URI")

        if uri in self.decrypted_data:
            del self.decrypted_data[uri]
            # Clear from cache
            self._totp_cache.pop(uri, None)
            logger.info("Successfully deleted OTP entry")
            return True

        logger.warning("URI not found for deletion")
        return False

    def _clear_sensitive_data(self) -> None:
        """Clear sensitive data from memory."""
        if self.key:
            # Overwrite key in place with zeros (bytearray is mutable, unlike bytes)
            for i in range(len(self.key)):
                self.key[i] = 0
            self.key = None

        self._totp_cache.clear()

        logger.debug("Sensitive data cleared from memory")

    def lock(self) -> None:
        """
        Lock the vault and clear sensitive data from memory.

        After locking, unlock_with_password() must be called again
        to access the vault.
        """
        logger.info("Locking vault")
        self.is_unlocked = False
        self.decrypted_data.clear()
        self._clear_sensitive_data()

    def __del__(self):
        """Ensure sensitive data is cleared on deletion."""
        self._clear_sensitive_data()
