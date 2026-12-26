# Copyright 2025 ecki
# SPDX-License-Identifier: Apache-2.0

"""Application-specific exceptions. Their messages are shown to the user."""


class OTPException(Exception):
    """Base exception for all OTP application errors."""


class QRCodeNotFoundError(OTPException):
    """No readable QR code was found in an image."""


class InvalidPasswordError(OTPException):
    """The password is wrong, or the vault is locked or has no password yet."""


class ConfigFileError(OTPException):
    """The config file is damaged or can't be read or written."""


class UriError(OTPException):
    """An OTP URI is invalid, unsupported or already in the vault."""
