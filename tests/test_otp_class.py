"""Tests for otp_class.OtpClass."""

import json
import os
import time

import pyotp
import pytest

from vaultotp import exceptions
from vaultotp.otp_class import OtpClass, OtpEntry, SortOrder

TOTP_URI_A = "otpauth://totp/Alpha:aaa@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Alpha"
TOTP_URI_B = "otpauth://totp/Beta:bbb@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Beta"


@pytest.fixture
def unlocked_otp():
    """A freshly-created, already-unlocked vault (no password set yet)."""
    otp = OtpClass()
    assert otp.is_unlocked
    return otp


def test_new_vault_starts_unlocked(unlocked_otp):
    assert unlocked_otp.is_unlocked
    assert unlocked_otp.decrypted_data == {}


def test_add_uri_creates_entry(unlocked_otp):
    unlocked_otp.add_uri(TOTP_URI_A, date=1000.0)

    entry = unlocked_otp.get_entry(TOTP_URI_A)
    assert entry is not None
    assert entry.uri == TOTP_URI_A
    assert entry.created_at == 1000.0
    assert entry.name == "aaa@example.com"


def test_add_duplicate_uri_raises(unlocked_otp):
    unlocked_otp.add_uri(TOTP_URI_A)
    with pytest.raises(exceptions.UriError):
        unlocked_otp.add_uri(TOTP_URI_A)


def test_add_invalid_uri_raises(unlocked_otp):
    with pytest.raises(exceptions.UriError):
        unlocked_otp.add_uri("not-an-otp-uri")


def test_add_empty_uri_raises(unlocked_otp):
    with pytest.raises(exceptions.UriError):
        unlocked_otp.add_uri("   ")


def test_gen_otp_number_returns_six_digits(unlocked_otp):
    unlocked_otp.add_uri(TOTP_URI_A)
    code = unlocked_otp.gen_otp_number(TOTP_URI_A)
    assert code != "-1"
    assert len(code) == 6
    assert code.isdigit()


def test_gen_otp_number_unknown_uri_returns_sentinel(unlocked_otp):
    assert unlocked_otp.gen_otp_number("otpauth://totp/Unknown?secret=X") == "-1"


def test_gen_otp_batch(unlocked_otp):
    unlocked_otp.add_uri(TOTP_URI_A)
    unlocked_otp.add_uri(TOTP_URI_B)

    results = unlocked_otp.gen_otp_batch([TOTP_URI_A, TOTP_URI_B], date=1_700_000_000.0)

    assert set(results.keys()) == {TOTP_URI_A, TOTP_URI_B}
    assert all(len(code) == 6 for code in results.values())


def test_search_matches_name_and_uri(unlocked_otp):
    unlocked_otp.add_uri(TOTP_URI_A)
    unlocked_otp.add_uri(TOTP_URI_B)

    assert unlocked_otp.search("alpha") == [TOTP_URI_A]
    assert unlocked_otp.search("BETA") == [TOTP_URI_B]
    assert unlocked_otp.search("nonexistent") == []
    assert set(unlocked_otp.search("")) == {TOTP_URI_A, TOTP_URI_B}


def test_delete_uri(unlocked_otp):
    unlocked_otp.add_uri(TOTP_URI_A)

    assert unlocked_otp.delete_uri(TOTP_URI_A) is True
    assert unlocked_otp.get_entry(TOTP_URI_A) is None
    assert unlocked_otp.delete_uri(TOTP_URI_A) is False


def test_get_sorted_uris_by_name(unlocked_otp):
    unlocked_otp.add_uri(TOTP_URI_B, date=1.0)
    unlocked_otp.add_uri(TOTP_URI_A, date=2.0)

    assert unlocked_otp.get_sorted_uris(SortOrder.NAME_ASC) == [TOTP_URI_A, TOTP_URI_B]
    assert unlocked_otp.get_sorted_uris(SortOrder.NAME_DESC) == [TOTP_URI_B, TOTP_URI_A]


def test_get_sorted_uris_by_date(unlocked_otp):
    unlocked_otp.add_uri(TOTP_URI_A, date=2.0)
    unlocked_otp.add_uri(TOTP_URI_B, date=1.0)

    assert unlocked_otp.get_sorted_uris(SortOrder.DATE_ASC) == [TOTP_URI_B, TOTP_URI_A]
    assert unlocked_otp.get_sorted_uris(SortOrder.DATE_DESC) == [TOTP_URI_A, TOTP_URI_B]


def test_set_new_password_rejects_short_password(unlocked_otp):
    with pytest.raises(ValueError):
        unlocked_otp.set_new_password("abc")


def test_save_and_reload_roundtrip_with_correct_password():
    otp = OtpClass()
    otp.set_new_password("correct horse")
    otp.add_uri(TOTP_URI_A, date=42.0)
    otp.save()

    reloaded = OtpClass()
    assert not reloaded.is_unlocked
    reloaded.unlock_with_password("correct horse")

    assert reloaded.is_unlocked
    entry = reloaded.get_entry(TOTP_URI_A)
    assert entry is not None
    assert entry.created_at == 42.0


def test_unlock_with_wrong_password_raises():
    otp = OtpClass()
    otp.set_new_password("correct horse")
    otp.add_uri(TOTP_URI_A)
    otp.save()

    reloaded = OtpClass()
    with pytest.raises(exceptions.InvalidPasswordError):
        reloaded.unlock_with_password("wrong password")
    assert not reloaded.is_unlocked


def test_unlock_with_empty_password_raises():
    otp = OtpClass()
    otp.set_new_password("correct horse")
    otp.save()

    reloaded = OtpClass()
    with pytest.raises(exceptions.InvalidPasswordError):
        reloaded.unlock_with_password("")


def test_lock_clears_key_and_data(unlocked_otp):
    unlocked_otp.set_new_password("correct horse")
    unlocked_otp.add_uri(TOTP_URI_A)

    unlocked_otp.lock()

    assert not unlocked_otp.is_unlocked
    assert unlocked_otp.decrypted_data == {}
    assert unlocked_otp.key is None


def test_export_to_json(unlocked_otp, tmp_path):
    unlocked_otp.add_uri(TOTP_URI_A, date=1.0)
    export_file = tmp_path / "export.json"

    unlocked_otp.export_to_json(str(export_file))

    data = json.loads(export_file.read_text())
    assert TOTP_URI_A in data
    assert data[TOTP_URI_A]["created_at"] == 1.0


def test_import_from_json_adds_new_entries(unlocked_otp, tmp_path):
    import_file = tmp_path / "import.json"
    import_file.write_text(json.dumps({TOTP_URI_A: {"uri": TOTP_URI_A, "created_at": 5.0}}))

    imported, skipped = unlocked_otp.import_from_json(str(import_file))

    assert imported == 1
    assert skipped == 0
    assert unlocked_otp.get_entry(TOTP_URI_A).created_at == 5.0


def test_import_from_json_skips_duplicates(unlocked_otp, tmp_path):
    unlocked_otp.add_uri(TOTP_URI_A)
    import_file = tmp_path / "import.json"
    import_file.write_text(json.dumps({TOTP_URI_A: {"uri": TOTP_URI_A, "created_at": 5.0}}))

    imported, skipped = unlocked_otp.import_from_json(str(import_file))

    assert imported == 0
    assert skipped == 1


def test_import_from_json_skips_invalid_entries(unlocked_otp, tmp_path):
    import_file = tmp_path / "import.json"
    import_file.write_text(json.dumps({"not-a-valid-uri": {"uri": "not-a-valid-uri"}}))

    imported, skipped = unlocked_otp.import_from_json(str(import_file))

    assert imported == 0
    assert skipped == 1


def test_export_to_json_raises_when_locked(tmp_path):
    otp = OtpClass()
    otp.set_new_password("correct horse")
    otp.save()

    locked = OtpClass()
    assert not locked.is_unlocked
    with pytest.raises(exceptions.InvalidPasswordError):
        locked.export_to_json(str(tmp_path / "export.json"))


def test_import_from_json_raises_when_locked(tmp_path):
    otp = OtpClass()
    otp.set_new_password("correct horse")
    otp.save()

    locked = OtpClass()
    import_file = tmp_path / "import.json"
    import_file.write_text("{}")

    with pytest.raises(exceptions.InvalidPasswordError):
        locked.import_from_json(str(import_file))


def test_export_to_json_without_metadata_omits_created_at(unlocked_otp, tmp_path):
    unlocked_otp.add_uri(TOTP_URI_A, date=123.0)
    export_file = tmp_path / "export.json"

    unlocked_otp.export_to_json(str(export_file), include_metadata=False)

    data = json.loads(export_file.read_text())
    assert data[TOTP_URI_A] == {"uri": TOTP_URI_A}


def test_export_to_json_empty_vault_writes_empty_object(unlocked_otp, tmp_path):
    export_file = tmp_path / "export.json"
    unlocked_otp.export_to_json(str(export_file))
    assert json.loads(export_file.read_text()) == {}


def test_export_to_json_raises_os_error_for_missing_parent_dir(unlocked_otp, tmp_path):
    unlocked_otp.add_uri(TOTP_URI_A)
    bad_path = tmp_path / "nonexistent_dir" / "export.json"

    with pytest.raises(OSError):
        unlocked_otp.export_to_json(str(bad_path))


@pytest.mark.skipif(os.name == "nt", reason="POSIX file permissions only")
def test_export_to_json_sets_file_permissions_owner_only(unlocked_otp, tmp_path):
    unlocked_otp.add_uri(TOTP_URI_A)
    export_file = tmp_path / "export.json"

    unlocked_otp.export_to_json(str(export_file))

    mode = export_file.stat().st_mode & 0o777
    assert mode == 0o600


def test_import_from_json_missing_file_raises_os_error(unlocked_otp, tmp_path):
    missing_file = tmp_path / "missing.json"
    with pytest.raises(OSError):
        unlocked_otp.import_from_json(str(missing_file))


def test_import_from_json_invalid_json_raises(unlocked_otp, tmp_path):
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("not valid json {{{")

    with pytest.raises(json.JSONDecodeError):
        unlocked_otp.import_from_json(str(bad_file))


def test_import_from_json_overwrites_duplicates_when_not_skipping(unlocked_otp, tmp_path):
    unlocked_otp.add_uri(TOTP_URI_A, date=1.0)
    import_file = tmp_path / "import.json"
    import_file.write_text(json.dumps({TOTP_URI_A: {"uri": TOTP_URI_A, "created_at": 999.0}}))

    imported, skipped = unlocked_otp.import_from_json(str(import_file), skip_duplicates=False)

    assert imported == 1
    assert skipped == 0
    assert unlocked_otp.get_entry(TOTP_URI_A).created_at == 999.0


def test_import_from_json_missing_created_at_defaults_to_now(unlocked_otp, tmp_path):
    import_file = tmp_path / "import.json"
    import_file.write_text(json.dumps({TOTP_URI_A: {"uri": TOTP_URI_A}}))

    before = time.time()
    unlocked_otp.import_from_json(str(import_file))
    after = time.time()

    created_at = unlocked_otp.get_entry(TOTP_URI_A).created_at
    assert before <= created_at <= after


def test_import_from_json_skips_malformed_entry_value(unlocked_otp, tmp_path):
    import_file = tmp_path / "import.json"
    import_file.write_text(json.dumps({TOTP_URI_A: "not-a-dict"}))

    imported, skipped = unlocked_otp.import_from_json(str(import_file))

    assert imported == 0
    assert skipped == 1


def test_export_then_import_roundtrip(unlocked_otp, tmp_path):
    unlocked_otp.add_uri(TOTP_URI_A, date=10.0)
    unlocked_otp.add_uri(TOTP_URI_B, date=20.0)
    export_file = tmp_path / "export.json"
    unlocked_otp.export_to_json(str(export_file))

    unlocked_otp.delete_uri(TOTP_URI_A)
    unlocked_otp.delete_uri(TOTP_URI_B)
    assert unlocked_otp.decrypted_data == {}

    imported, skipped = unlocked_otp.import_from_json(str(export_file))

    assert imported == 2
    assert skipped == 0
    assert unlocked_otp.get_entry(TOTP_URI_A).created_at == 10.0
    assert unlocked_otp.get_entry(TOTP_URI_B).created_at == 20.0


def test_codes_change_with_the_time_window(unlocked_otp):
    """A code must not be shown any longer than it is valid."""
    unlocked_otp.add_uri(TOTP_URI_A)
    totp = pyotp.TOTP("JBSWY3DPEHPK3PXP")
    start = 1_700_000_010  # start of a 30 second window

    for date in (start + 20, start + 29, start + 30, start + 45):
        assert unlocked_otp.gen_otp_number(TOTP_URI_A, date) == totp.at(date)


def test_custom_period_and_digits(unlocked_otp):
    uri = TOTP_URI_A + "&period=60&digits=8"
    unlocked_otp.add_uri(uri)
    totp = pyotp.TOTP("JBSWY3DPEHPK3PXP", digits=8, interval=60)
    for date in (1_700_000_000, 1_700_000_045):
        assert unlocked_otp.gen_otp_number(uri, date) == totp.at(date)


@pytest.mark.parametrize("uri", [
    "otpauth://hotp/Alpha:aaa?secret=JBSWY3DPEHPK3PXP&counter=1",  # counter-based
    "otpauth://totp/Alpha:aaa?secret=not-base32!",
])
def test_uris_without_usable_codes_are_rejected(unlocked_otp, tmp_path, uri):
    with pytest.raises(exceptions.UriError):
        unlocked_otp.add_uri(uri)

    import_file = tmp_path / "import.json"
    import_file.write_text(json.dumps({uri: {"uri": uri}}))
    assert unlocked_otp.import_from_json(str(import_file)) == (0, 1)


def test_search_ignores_uri_syntax_and_secret(unlocked_otp):
    unlocked_otp.add_uri(TOTP_URI_A)
    for query in ("totp", "secret", "JBSWY3"):
        assert unlocked_otp.search(query) == []


def test_sorted_uris_can_be_filtered(unlocked_otp):
    unlocked_otp.add_uri(TOTP_URI_B)
    unlocked_otp.add_uri(TOTP_URI_A)
    assert unlocked_otp.get_sorted_uris(query="example") == [TOTP_URI_A, TOTP_URI_B]
    assert unlocked_otp.get_sorted_uris(query="beta") == [TOTP_URI_B]


@pytest.mark.parametrize(("uri", "label"), [
    (TOTP_URI_A, "Alpha (aaa@example.com)"),
    ("otpauth://totp/Jane%20Doe?secret=JBSWY3DPEHPK3PXP", "Jane Doe"),
    ("otpauth://totp/M%C3%BCller?broken", "Müller"),
])
def test_label(uri, label):
    assert OtpEntry(uri).label == label


def test_new_vault_cannot_be_saved_without_password(unlocked_otp):
    assert unlocked_otp.needs_password
    unlocked_otp.add_uri(TOTP_URI_A)
    with pytest.raises(exceptions.InvalidPasswordError):
        unlocked_otp.save()


def test_starting_twice_without_setting_a_password():
    OtpClass().config.save()
    assert OtpClass().needs_password


def test_emptied_vault_still_checks_the_password():
    otp = OtpClass()
    otp.set_new_password("correct horse")
    otp.save()

    reloaded = OtpClass()
    assert not reloaded.is_unlocked
    with pytest.raises(exceptions.InvalidPasswordError):
        reloaded.unlock_with_password("wrong password")


def test_missing_salt_is_not_replaced(isolated_config_dir):
    config_file = isolated_config_dir / "config.json"
    config_file.write_text('{"encrypted": "abc"}')
    with pytest.raises(exceptions.ConfigFileError):
        OtpClass()
    assert config_file.read_text() == '{"encrypted": "abc"}'


def test_quick_saves_each_get_a_backup_and_old_ones_are_removed(unlocked_otp, isolated_config_dir):
    unlocked_otp.set_new_password("correct horse")
    for _ in range(4):
        unlocked_otp.save()  # the first one has nothing to back up
    assert len(list(isolated_config_dir.glob("config.json.backup_*"))) == 3
    for _ in range(4):
        unlocked_otp.save()
    assert len(list(isolated_config_dir.glob("config.json.backup_*"))) == 5


def test_failed_save_is_not_written_later(unlocked_otp, monkeypatch):
    unlocked_otp.set_new_password("correct horse")
    unlocked_otp.save()
    before = unlocked_otp.config.get("encrypted")

    def fail():
        raise OSError("disk full")

    monkeypatch.setattr(unlocked_otp.config, "save", fail)
    unlocked_otp.add_uri(TOTP_URI_A)
    with pytest.raises(exceptions.ConfigFileError):
        unlocked_otp.save()
    assert unlocked_otp.config.get("encrypted") == before


@pytest.mark.parametrize("content", ["[]", '"text"'])
def test_import_rejects_other_json_files(unlocked_otp, tmp_path, content):
    import_file = tmp_path / "import.json"
    import_file.write_text(content)
    with pytest.raises(ValueError, match="not a VaultOTP export"):
        unlocked_otp.import_from_json(str(import_file))


def test_import_skips_unusable_dates(unlocked_otp, tmp_path):
    import_file = tmp_path / "import.json"
    import_file.write_text(json.dumps({TOTP_URI_A: {"created_at": "x"}, TOTP_URI_B: {"created_at": 1e30}}))
    assert unlocked_otp.import_from_json(str(import_file)) == (0, 2)
