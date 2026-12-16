"""Run only the bundled fictional fixture; no user-supplied file or network input."""
from __future__ import annotations

import json
import os
import sys

from .pipeline import SyntheticApproval, run_synthetic_ingestion


def main() -> int:
    if os.environ.get("ENVIRONMENT") != "development" or os.environ.get("EI_INGESTION_MODE") != "synthetic":
        print("identity ingestion refused: synthetic development mode required", file=sys.stderr)
        return 2
    email_key = os.environ.get("EI_HMAC_EMAIL_KEY", "")
    phone_key = os.environ.get("EI_HMAC_PHONE_KEY", "")
    signing_key = os.environ.get("EI_DATASET_SIGNING_KEY", "")
    if min(map(len, (email_key, phone_key, signing_key))) < 32:
        print("identity ingestion refused: synthetic test keys must be at least 32 characters", file=sys.stderr)
        return 2

    class Provider:
        def key_for(self, kind: str):
            return (email_key if kind == "email" else phone_key, "synthetic-v1")
        def signing_key(self):
            return signing_key

    fixture = [
        {
            "email": "alice@example.test",
            "phone": "+61400000000",
            "data_classes": ["email_address", "phone_number", "date_of_birth"],
            "incident_reference": "fixture:synthetic-incident-001",
        }
    ]
    approval = SyntheticApproval(
        source_id="synthetic-fixtures",
        source_type="synthetic",
        purpose="synthetic_validation",
        approval_status="approved",
        primary_approver="synthetic-ci-approver-a",
        secondary_approver="synthetic-ci-approver-b",
        provenance_reference="fixture:synthetic-approval-001",
    )
    result = run_synthetic_ingestion(fixture, approval, Provider())
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
