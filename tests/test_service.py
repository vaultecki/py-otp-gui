"""Tests for service.read_uri_from_qr_image."""

from pathlib import Path

import pytest
from PIL import Image

from vaultotp import exceptions, service
from vaultotp.qr_generator import QRGenerator

TEST_URI = "otpauth://totp/TestApp:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=TestApp"


def test_read_uri_from_qr_image_decodes_valid_qr_code(tmp_path):
    qr_file = tmp_path / "qr.png"
    QRGenerator.save_qr_to_file(TEST_URI, str(qr_file))

    assert service.read_uri_from_qr_image(str(qr_file)) == TEST_URI


def test_read_uri_from_qr_image_missing_file_raises_file_not_found(tmp_path):
    missing_file = tmp_path / "missing.png"
    with pytest.raises(FileNotFoundError):
        service.read_uri_from_qr_image(str(missing_file))


def test_read_uri_from_qr_image_image_without_qr_code_raises(tmp_path):
    plain_image = tmp_path / "plain.png"
    Image.new("RGB", (100, 100), color="white").save(plain_image)

    with pytest.raises(exceptions.QRCodeNotFoundError):
        service.read_uri_from_qr_image(str(plain_image))


def test_read_uri_from_qr_image_unreadable_file_raises_file_not_found(tmp_path):
    garbage_file = tmp_path / "garbage.png"
    garbage_file.write_bytes(b"not a real image")

    with pytest.raises(FileNotFoundError):
        service.read_uri_from_qr_image(str(garbage_file))


def test_reads_example_image():
    example = Path(__file__).parent / "data" / "example.png"
    assert service.read_uri_from_qr_image(str(example)).startswith("otpauth://totp/")


def test_reads_path_with_umlauts(tmp_path):
    qr_file = tmp_path / "Schlüssel für Büro.png"
    QRGenerator.save_qr_to_file(TEST_URI, str(qr_file))
    assert service.read_uri_from_qr_image(str(qr_file)) == TEST_URI


def test_reads_qr_code_with_transparent_background(tmp_path):
    qr_file = tmp_path / "qr.png"
    code = QRGenerator.generate_qr_image(TEST_URI).convert("L")
    image = Image.new("RGBA", code.size, (0, 0, 0, 255))
    image.putalpha(code.point(lambda value: 255 - value))
    image.save(qr_file)
    assert service.read_uri_from_qr_image(str(qr_file)) == TEST_URI
