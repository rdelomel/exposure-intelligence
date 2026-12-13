"""Synthetic fixture source for development and automated tests only.

Never replace these fixtures with real leaked data. A production source adapter
must pass the source-permission and privacy review documented in /docs.
"""
SYNTHETIC_RECORDS = [
    {
        "kind": "email",
        "value": "alice@example.test",
        "exposure_type": "synthetic_test_breach",
        "severity": "high",
        "confidence": 99,
        "summary": "Synthetic fixture: test email appears in a fictional training dataset.",
    },
    {
        "kind": "username",
        "value": "alice-demo",
        "exposure_type": "synthetic_reused_username",
        "severity": "low",
        "confidence": 95,
        "summary": "Synthetic fixture: test username appears in a fictional demo dataset.",
    },
]
