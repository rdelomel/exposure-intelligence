"""Regression tests for routing scoped Tor metadata into incident evidence."""
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import sys

ROOT = Path(__file__).resolve().parents[3]
RUNNER_PATH = ROOT / "research-onion-collector" / "cloudflare_runner.py"
spec = importlib.util.spec_from_file_location("cloudflare_tor_runner", RUNNER_PATH)
runner = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = runner
spec.loader.exec_module(runner)


def test_tor_runner_preserves_exact_page_url_only_for_incident_queue(monkeypatch):
    result = {
        "status": "succeeded",
        "pages_requested": 1,
        "pages_accepted": 1,
        "bytes_received": 512,
        "error_code": None,
        "observations": [{
            "source_reference": "notice-2026-001",
            "source_url": "http://examplev3.onion/research/notice-001",
            "document_fingerprint": "a" * 64,
            "incident_type": "breach_notice",
            "incident_date": "2026-12-01",
        }],
    }
    monkeypatch.setattr(
        runner.subprocess, "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0, stdout=json.dumps(result), stderr=""
        ),
    )
    target = {
        "target_id": "approved-target",
        "source_id": "approved-onion-source",
        "onion_origin": "http://examplev3.onion",
        "start_path": "/research",
        "allowed_path_prefixes": ["/research"],
        "max_pages": 1,
        "max_depth": 0,
        "max_bytes_per_page": 8192,
        "min_interval_seconds": 5,
    }
    incident_report, _ = runner.run_collector(target, include_source_url=True)
    ordinary_report, _ = runner.run_collector(target)
    assert incident_report["observations"][0]["source_url"] == result["observations"][0]["source_url"]
    assert "source_url" not in ordinary_report["observations"][0]
