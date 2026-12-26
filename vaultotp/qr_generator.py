# Copyright 2025 ecki
# SPDX-License-Identifier: Apache-2.0

"""
QR Code Generator Module - Creates QR codes from OTP URIs.

This module generates QR codes that can be scanned by authenticator apps.
"""

import logging
from pathlib import Path

import qrcode
from PIL import Image, ImageTk

logger = logging.getLogger(__name__)


class QRGenerator:
    """
    Generate QR codes for OTP URIs.

    Uses the qrcode library to create QR codes that can be displayed
    in the GUI or saved to files.
    """

    @staticmethod
    def generate_qr_image(uri: str, size: int = 300) -> Image.Image | None:
        """
        Generate QR code image from OTP URI.

        Args:
            uri: OTP URI (e.g., otpauth://totp/...)
            size: Size of the QR code in pixels

        Returns:
            PIL Image object or None on error
        """
        try:
            logger.debug(f"Generating QR code (size: {size})")

            # Create QR code
            qr = qrcode.QRCode(
                version=1,  # Auto-adjust size
                error_correction=qrcode.constants.ERROR_CORRECT_H,  # High error correction
                box_size=10,
                border=4,
            )

            qr.add_data(uri)
            qr.make(fit=True)

            # Create image
            img = qr.make_image(fill_color="black", back_color="white")

            # Resize to desired size
            img = img.resize((size, size), Image.Resampling.LANCZOS)

            logger.debug("QR code generated successfully")
            return img

        except Exception as e:
            logger.error(f"Failed to generate QR code: {e}")
            return None

    @staticmethod
    def generate_qr_photoimage(uri: str, size: int = 300) -> ImageTk.PhotoImage | None:
        """
        Generate QR code as Tkinter PhotoImage.

        Args:
            uri: OTP URI
            size: Size in pixels

        Returns:
            PhotoImage for use in Tkinter or None on error
        """
        try:
            img = QRGenerator.generate_qr_image(uri, size)
            if img:
                photo = ImageTk.PhotoImage(img)
                return photo
            return None
        except Exception as e:
            logger.error(f"Failed to create PhotoImage: {e}")
            return None

    @staticmethod
    def save_qr_to_file(uri: str, filepath: str, size: int = 500) -> bool:
        """
        Save QR code to image file.

        Args:
            uri: OTP URI
            filepath: Path to save image (PNG recommended)
            size: Size in pixels

        Returns:
            True if successful, False otherwise
        """
        try:
            img = QRGenerator.generate_qr_image(uri, size)
            if img:
                # The code contains the secret, so keep the file owner-only
                path = Path(filepath)
                path.touch(mode=0o600)
                path.chmod(0o600)
                img.save(path, "PNG")
                logger.info(f"QR code saved to: {filepath}")
                return True
            return False
        except Exception as e:
            logger.error(f"Failed to save QR code: {e}")
            return False
