import hashlib
import hmac
import re


def normalise_identifier(kind: str, value: str) -> str:
    """Conservative canonicalisation; validation/verification belongs to callers."""
    value = value.strip()
    if kind == "email":
        return value.casefold()
    if kind == "phone":
        # Preserve a leading plus and digits only. Country-aware parsing is a later task.
        return ("+" if value.startswith("+") else "") + re.sub(r"\D", "", value)
    if kind in {"username", "name"}:
        return " ".join(value.casefold().split())
    raise ValueError("Unsupported identifier kind")


def fingerprint_identifier(kind: str, value: str, secret: str) -> str:
    """Return a keyed fingerprint; do not use plain hashes for low-entropy identifiers."""
    if len(secret.encode("utf-8")) < 32:
        raise ValueError("HMAC secret must be at least 32 bytes")
    canonical = normalise_identifier(kind, value)
    message = f"exposure-intelligence:v1:{kind}:{canonical}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
