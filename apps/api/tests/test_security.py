import pytest

from app.security import fingerprint_identifier, normalise_identifier


SECRET = "a-development-secret-that-is-at-least-32-bytes"


def test_email_is_casefolded():
    assert normalise_identifier("email", " User@Example.com ") == "user@example.com"


def test_fingerprint_is_stable_for_normalised_email():
    assert fingerprint_identifier("email", "User@Example.com", SECRET) == fingerprint_identifier("email", " user@example.com ", SECRET)


def test_fingerprint_is_keyed():
    assert fingerprint_identifier("email", "user@example.com", SECRET) != fingerprint_identifier("email", "user@example.com", SECRET + "x")


def test_rejects_short_secret():
    with pytest.raises(ValueError):
        fingerprint_identifier("email", "user@example.com", "short")
