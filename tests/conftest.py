"""Shared pytest fixtures."""

import pytest

from vaultotp import config_manager


@pytest.fixture(autouse=True)
def isolated_config_dir(tmp_path, monkeypatch):
    """Redirect ConfigManager to a throwaway directory for every test.

    Without this, OtpClass() would read/write the user's real
    ~/.config/ThaOTP/config.json.
    """
    monkeypatch.setattr(
        config_manager.ConfigManager,
        "_get_config_path",
        staticmethod(lambda app_name: tmp_path),
    )
    return tmp_path
