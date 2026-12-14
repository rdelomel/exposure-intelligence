import base64
import hashlib

from onion_address import is_valid_v3_onion_host


def _hostname(public_key=bytes(range(32)), version=3):
    version_byte = bytes([version])
    checksum = hashlib.sha3_256(
        b".onion checksum" + public_key + version_byte
    ).digest()[:2]
    return base64.b32encode(
        public_key + checksum + version_byte
    ).decode("ascii").lower()


def test_accepts_valid_tor_v3_hostname():
    assert is_valid_v3_onion_host(_hostname())
    assert is_valid_v3_onion_host(_hostname().upper())
    assert is_valid_v3_onion_host(_hostname() + ".onion")


def test_rejects_invalid_length_and_base32_alphabet():
    valid = _hostname()
    assert not is_valid_v3_onion_host(valid[:-1])
    assert not is_valid_v3_onion_host(valid + "a")
    assert not is_valid_v3_onion_host("0" + valid[1:])


def test_rejects_invalid_checksum():
    valid = _hostname()
    replacement = "a" if valid[0] != "a" else "b"
    assert not is_valid_v3_onion_host(replacement + valid[1:])


def test_rejects_non_v3_version_even_with_matching_checksum():
    assert not is_valid_v3_onion_host(_hostname(version=2))


def test_rejects_non_string_values():
    assert not is_valid_v3_onion_host(None)
    assert not is_valid_v3_onion_host(123)
