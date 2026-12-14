"""Strict validation for Tor v3 onion service hostnames."""
import base64
import binascii
import hashlib
import re

_V3_HOST = re.compile(r"^[a-z2-7]{56}$", re.IGNORECASE)


def is_valid_v3_onion_host(host: str | None) -> bool:
    """Validate v3 hostname length, base32 encoding, version and checksum."""
    if not isinstance(host, str):
        return False
    if host.lower().endswith(".onion"):
        host = host[:-6]
    if not _V3_HOST.fullmatch(host):
        return False

    try:
        decoded = base64.b32decode(host.upper())
    except (ValueError, binascii.Error):
        return False

    if len(decoded) != 35:
        return False

    public_key = decoded[:32]
    checksum = decoded[32:34]
    version = decoded[34:35]

    if version != bytes([3]):
        return False

    expected = hashlib.sha3_256(
        b".onion checksum" + public_key + version
    ).digest()[:2]

    return checksum == expected
