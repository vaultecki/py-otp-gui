# Copyright 2025 ecki
# SPDX-License-Identifier: Apache-2.0

"""Reads QR codes from image files."""

import cv2
import numpy as np
from PIL import Image

from vaultotp import exceptions


def read_uri_from_qr_image(filepath: str) -> str:
    """
    Read a QR code image and return the text it contains.

    Raises:
        FileNotFoundError: If the file doesn't exist or isn't a readable image
        QRCodeNotFoundError: If the image contains no readable QR code
    """
    # Pillow instead of cv2.imread, which can't open paths with non-ASCII
    # characters on Windows and turns transparent backgrounds black.
    try:
        with Image.open(filepath) as source:
            rgba = source.convert("RGBA")
    except (OSError, ValueError, Image.DecompressionBombError) as e:
        raise FileNotFoundError(f"The image '{filepath}' could not be found or read.") from e

    image = Image.new("RGBA", rgba.size, "white")
    image.alpha_composite(rgba)
    pixels = np.asarray(image.convert("L"))

    decoded_text, _, _ = cv2.QRCodeDetector().detectAndDecode(pixels)
    if not decoded_text:
        raise exceptions.QRCodeNotFoundError("No QR code was found in the image.")

    return decoded_text
