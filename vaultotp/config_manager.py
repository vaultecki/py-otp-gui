# Copyright 2025 ecki
# SPDX-License-Identifier: Apache-2.0

"""
Configuration Manager Module - Handles application configuration storage.

This module provides persistent configuration storage with automatic
directory creation and error handling.
"""

import json
import logging
import os
import tempfile
from pathlib import Path
from typing import Any

from vaultotp import exceptions

logger = logging.getLogger(__name__)


class ConfigManager:
    """
    Manages application configuration with JSON file storage.

    Features:
    - Automatic config directory creation
    - Platform-specific paths (Windows/Linux)
    - Refuses to load damaged files instead of overwriting them later
    - Atomic saving
    - Type-safe get/set operations
    """

    def __init__(self, app_name: str = "ThaOTP", filename: str = "config.json"):
        """
        Initialize the configuration manager.

        Args:
            app_name: Application name for config directory
            filename: Configuration filename
        """
        self.app_name = app_name
        self.config_path: Path = self._get_config_path(app_name)
        self.config_file: Path = self.config_path / filename
        self.data: dict[str, Any] = {}
        self._ensure_directory_exists()
        self.load()

    @staticmethod
    def _get_config_path(app_name: str) -> Path:
        """
        Get platform-specific configuration directory path.

        Args:
            app_name: Application name for directory

        Returns:
            Full path to config directory

        Platform paths:
            - Windows: %LOCALAPPDATA%\\{app_name}
            - Linux/Mac: ~/.config/{app_name}
        """
        home_dir = Path.home()

        if os.name == "nt":  # Windows
            config_dir = home_dir / "AppData" / "Local" / app_name
        else:  # Linux, Mac, Unix
            config_dir = home_dir / ".config" / app_name

        logger.debug(f"Config path determined: {config_dir}")
        return config_dir

    def _ensure_directory_exists(self) -> None:
        """
        Create config directory if it doesn't exist.

        Creates all intermediate directories as needed.
        """
        if not self.config_path.exists():
            try:
                self.config_path.mkdir(parents=True, exist_ok=True)
                logger.info(f"Created config directory: {self.config_path}")
            except OSError as e:
                logger.error(f"Failed to create config directory: {e}")
                raise

        try:
            # Restrict to owner-only so other local users can't read the vault
            self.config_path.chmod(0o700)
        except OSError as e:
            logger.warning(f"Could not set config directory permissions: {e}")

    def load(self) -> None:
        """
        Load configuration from file.

        A missing file means an empty config. A file that exists but can't be
        read must not: the next save would overwrite the vault in it.

        Raises:
            ConfigFileError: If the file is damaged or can't be read
        """
        self.data = {}
        if not self.config_file.exists():
            logger.info("Config file not found, starting with empty config")
            return

        try:
            with self.config_file.open(encoding="utf-8") as f:
                data = json.load(f)
        except ValueError as e:  # invalid JSON or invalid UTF-8
            raise exceptions.ConfigFileError(self._damaged_message()) from e
        except OSError as e:
            raise exceptions.ConfigFileError(
                f"The config file could not be read: {e}"
            ) from e

        if not isinstance(data, dict):
            raise exceptions.ConfigFileError(self._damaged_message())

        self.data = data
        logger.info(f"Loaded config with {len(self.data)} entries")

    def _damaged_message(self) -> str:
        return (
            f"The config file is damaged:\n{self.config_file}\n\n"
            "It was not changed. You can replace it with one of the backups "
            f"({self.config_file.name}.backup_...) in the same folder."
        )

    def save(self) -> None:
        """
        Save configuration to file.

        Writes a temporary file first and then replaces the old one, so that a
        crash or a full disk can't leave a half-written vault behind.

        Raises:
            OSError: If file cannot be written
        """
        try:
            # Ensure directory still exists
            self._ensure_directory_exists()

            # Follow a symlink instead of replacing it
            target = self.config_file.resolve()
            # mkstemp creates the file readable and writable by its owner only
            fd, temp_name = tempfile.mkstemp(
                dir=target.parent, prefix=target.name + ".", suffix=".tmp"
            )
            temp_file = Path(temp_name)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(self.data, f, indent=4, ensure_ascii=False)
                    f.flush()
                    os.fsync(f.fileno())
                temp_file.replace(target)
            except BaseException:
                temp_file.unlink(missing_ok=True)
                raise

            logger.debug(f"Saved config with {len(self.data)} entries")

        except OSError as e:
            logger.error(f"Could not save config file: {e}")
            raise

    def get(self, key: str, default: Any = None) -> Any:
        """
        Get configuration value by key.

        Args:
            key: Configuration key
            default: Default value if key not found

        Returns:
            Configuration value or default
        """
        value = self.data.get(key, default)
        logger.debug(f"Config get: {key} = {type(value).__name__}")
        return value

    def set(self, key: str, value: Any) -> None:
        """
        Set configuration value.

        Args:
            key: Configuration key
            value: Value to store (must be JSON serializable)
        """
        logger.debug(f"Config set: {key} = {type(value).__name__}")
        self.data[key] = value

    def delete(self, key: str) -> bool:
        """
        Delete a configuration key.

        Args:
            key: Configuration key to delete

        Returns:
            True if key was deleted, False if key didn't exist
        """
        if key in self.data:
            del self.data[key]
            logger.debug(f"Config deleted: {key}")
            return True
        return False

    def has_key(self, key: str) -> bool:
        """
        Check if configuration key exists.

        Args:
            key: Configuration key to check

        Returns:
            True if key exists, False otherwise
        """
        return key in self.data

    def clear(self) -> None:
        """Clear all configuration data."""
        self.data.clear()
        logger.info("Config cleared")

    def get_all(self) -> dict:
        """
        Get all configuration data.

        Returns:
            Dictionary of all configuration entries
        """
        return self.data.copy()

    def __repr__(self) -> str:
        """String representation of config manager."""
        return f"ConfigManager(app='{self.app_name}', entries={len(self.data)})"
