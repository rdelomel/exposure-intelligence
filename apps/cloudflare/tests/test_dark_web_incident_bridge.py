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


def test_incident_worker_runs_only_sources_granted_by_task_claim(monkeypatch):
    task = {"task_id": "task-1", "source_ids": ["source-a", "source-b"]}
    claim = {"allowed_source_ids": ["source-b"]}
    target_a = {"source_id": "source-a", "target_id": "target-a"}
    target_b = {"source_id": "source-b", "target_id": "target-b"}
    api_calls = iter([
        {"disabled": False, "targets": [target_a, target_b]},
        {"disabled": False, "targets": [target_a, target_b]},
    ])
    incident_calls = []

    def api_request(method, path, payload=None):
        return next(api_calls)

    def incident_api_request(method, path, payload=None):
        incident_calls.append((method, path, payload))
        if method == "GET":
            return {"tasks": [task]}
        if path.endswith("/claim"):
            return claim
        return {"observations_inserted": len(payload["observations"])}

    collected = []
    def run_collector(target, *, include_source_url=False):
        collected.append(target["source_id"])
        return ({
            "status": "succeeded", "error_code": None,
            "observations": [{
                "source_reference": "notice-1",
                "source_url": "http://examplev3.onion/research/notice-1",
                "incident_type": "ransomware_claim",
                "incident_date": None,
            }],
        }, 0)

    monkeypatch.setattr(runner, "api_request", api_request)
    monkeypatch.setattr(runner, "incident_api_request", incident_api_request)
    monkeypatch.setattr(runner, "run_collector", run_collector)
    monkeypatch.setenv("EI_DARK_WEB_WORKER_ID", "test-worker")

    assert runner.incident_queue_main() == 0
    assert collected == ["source-b"]
    result_call = incident_calls[-1]
    assert result_call[2]["status"] == "completed"
    assert result_call[2]["observations"][0]["source_id"] == "source-b"


def test_incident_worker_stops_if_tor_kill_switch_activates_after_claim(monkeypatch):
    task = {"task_id": "task-2", "source_ids": ["source-a"]}
    api_calls = iter([
        {"disabled": False, "targets": [{"source_id": "source-a"}]},
        {"disabled": True, "targets": []},
    ])
    result_payloads = []
    def api_request(method, path, payload=None):
        return next(api_calls)

    def incident_api_request(method, path, payload=None):
        if method == "GET":
            return {"tasks": [task]}
        if path.endswith("/claim"):
            return {"allowed_source_ids": ["source-a"]}
        result_payloads.append(payload)
        return {"observations_inserted": 0}

    def forbidden_collector(*args, **kwargs):
        raise AssertionError("collector must not run after the kill switch activates")

    monkeypatch.setattr(runner, "api_request", api_request)
    monkeypatch.setattr(runner, "incident_api_request", incident_api_request)
    monkeypatch.setattr(runner, "run_collector", forbidden_collector)
    monkeypatch.setenv("EI_DARK_WEB_WORKER_ID", "test-worker")

    assert runner.incident_queue_main() == 0
    assert result_payloads[0]["status"] == "failed"
    assert result_payloads[0]["error_code"] == "tor_research_disabled"
    assert result_payloads[0]["observations"] == []


def test_incident_worker_rechecks_kill_switch_between_target_probes(monkeypatch):
    task = {"task_id": "task-3", "source_ids": ["source-a", "source-b"]}
    targets = [
        {"source_id": "source-a", "target_id": "target-a"},
        {"source_id": "source-b", "target_id": "target-b"},
    ]
    api_calls = iter([
        {"disabled": False, "targets": targets},
        {"disabled": False, "targets": targets},
        {"disabled": True, "targets": []},
    ])
    result_payloads = []
    collected = []

    def api_request(method, path, payload=None):
        return next(api_calls)

    def incident_api_request(method, path, payload=None):
        if method == "GET":
            return {"tasks": [task]}
        if path.endswith("/claim"):
            return {"allowed_source_ids": ["source-a", "source-b"]}
        result_payloads.append(payload)
        return {"observations_inserted": len(payload["observations"])}

    def run_collector(target, *, include_source_url=False):
        collected.append(target["source_id"])
        return ({
            "status": "succeeded", "error_code": None,
            "observations": [{
                "source_reference": "notice-a",
                "source_url": "http://examplev3.onion/research/notice-a",
                "incident_type": "ransomware_claim",
                "incident_date": None,
            }],
        }, 0)

    monkeypatch.setattr(runner, "api_request", api_request)
    monkeypatch.setattr(runner, "incident_api_request", incident_api_request)
    monkeypatch.setattr(runner, "run_collector", run_collector)
    monkeypatch.setenv("EI_DARK_WEB_WORKER_ID", "test-worker")

    assert runner.incident_queue_main() == 0
    assert collected == ["source-a"]
    assert result_payloads[0]["status"] == "partial"
    assert result_payloads[0]["error_code"] == "tor_research_disabled"
