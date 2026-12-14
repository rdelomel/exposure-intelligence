import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest


RUNNER_PATH = (
    Path(__file__).resolve().parents[3]
    / "research-onion-collector"
    / "cloudflare_runner.py"
)
SPEC = importlib.util.spec_from_file_location("nas_cloudflare_runner", RUNNER_PATH)
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


def test_control_plane_requires_https_origin(monkeypatch):
    monkeypatch.setenv("EI_CONTROL_PLANE_URL", "https://ei.example.workers.dev")
    assert runner.control_plane_base() == "https://ei.example.workers.dev"
    monkeypatch.setenv("EI_CONTROL_PLANE_URL", "http://ei.example.workers.dev")
    with pytest.raises(RuntimeError):
        runner.control_plane_base()


def test_control_plane_rejects_path_and_credentials(monkeypatch):
    for value in (
        "https://ei.example.workers.dev/api",
        "https://user:pass@ei.example.workers.dev",
        "https://ei.example.workers.dev?token=bad",
    ):
        monkeypatch.setenv("EI_CONTROL_PLANE_URL", value)
        with pytest.raises(RuntimeError):
            runner.control_plane_base()


def test_extract_collector_json_skips_compose_noise():
    output = (
        "[+] Creating 1/0\n"
        " ✔ Container research-onion-collector-tor-1 Running\n"
        '{"status":"succeeded","pages_requested":3,"observations":[]}\n'
    )
    result = runner.extract_collector_json(output)
    assert result["status"] == "succeeded"
    assert result["pages_requested"] == 3


def test_extract_collector_json_rejects_unexpected_output():
    with pytest.raises(RuntimeError):
        runner.extract_collector_json("collector failed without a result")


def test_run_collector_passes_only_approved_target_settings(monkeypatch):
    captured = {}

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return SimpleNamespace(
            stdout='{"status":"succeeded","pages_requested":3,"pages_accepted":3,'
                   '"bytes_received":1620,"observations":[{"source_reference":"notice-1",'
                   '"document_fingerprint":"'
                   '1a9fdb391c44c38f28eedaeee7e8892cf466eee72c4a1d5d8bcea897de6eb03f",'
                   '"incident_type":"breach_notice","incident_date":"2026-12-01"}],'
                   '"error_code":null}',
            stderr="",
            returncode=0,
        )

    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    target = {
        "target_id": "nas-owned-synthetic-target",
        "source_id": "nas-owned-synthetic-fixture",
        "onion_origin": "http://aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp3kead.onion",
        "start_path": "/research/index.html",
        "allowed_path_prefixes": ["/research"],
        "max_pages": 3,
        "max_depth": 1,
        "max_bytes_per_page": 131072,
        "min_interval_seconds": 5,
    }
    report, exit_code = runner.run_collector(target)
    assert exit_code == 0
    assert report["target_id"] == target["target_id"]
    assert report["pages_accepted"] == 3
    assert len(report["observations"]) == 1
    command = captured["command"]
    assert "EI_APPROVED_FOR_THIS_RUN=true" in command
    assert "EI_TARGET_ID=nas-owned-synthetic-target" in command
    assert captured["kwargs"]["timeout"] == 1200


def test_run_collector_reports_timeout_as_failed_run(monkeypatch):
    target = {
        "target_id": "timeout-target",
        "source_id": "synthetic-source",
        "onion_origin": "http://aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp3kead.onion",
        "start_path": "/research/index.html",
        "allowed_path_prefixes": ["/research"],
        "max_pages": 3,
        "max_depth": 1,
        "max_bytes_per_page": 131072,
        "min_interval_seconds": 5,
    }

    def timeout(*args, **kwargs):
        raise runner.subprocess.TimeoutExpired(args[0], kwargs["timeout"])

    monkeypatch.setattr(runner.subprocess, "run", timeout)
    report, exit_code = runner.run_collector(target)

    assert exit_code == 124
    assert report["status"] == "failed"
    assert report["error_code"] == "collector_timeout"
    assert report["pages_requested"] == 0
    assert report["pages_accepted"] == 0
    assert report["bytes_received"] == 0
    assert report["observations"] == []


def _target(target_id):
    return {"target_id": target_id}


def _successful_report(target):
    return ({
        "run_id": "00000000-0000-4000-8000-000000000001",
        "target_id": target["target_id"],
        "status": "succeeded",
        "pages_requested": 0,
        "pages_accepted": 0,
        "bytes_received": 0,
        "observations": [],
    }, 0)


def test_main_stops_before_next_target_when_kill_switch_engages(monkeypatch):
    targets = [_target("target-a"), _target("target-b")]
    responses = iter([
        {"targets": targets},
        {"targets": targets},
        {"persisted": True},
        {"disabled": True, "targets": [], "count": 0},
    ])
    calls = []
    monkeypatch.setattr(runner, "api_request", lambda method, path, payload=None: next(responses))
    monkeypatch.setattr(runner, "run_collector", lambda target: (calls.append(target["target_id"]) or _successful_report(target)))

    assert runner.main() == 0
    assert calls == ["target-a"]


def test_main_skips_target_revoked_before_its_turn(monkeypatch):
    initial = [_target("target-a"), _target("target-b")]
    responses = iter([
        {"targets": initial},
        {"targets": initial},
        {"persisted": True},
        {"targets": [_target("target-a")]},
    ])
    calls = []
    monkeypatch.setattr(runner, "api_request", lambda method, path, payload=None: next(responses))
    monkeypatch.setattr(runner, "run_collector", lambda target: (calls.append(target["target_id"]) or _successful_report(target)))

    assert runner.main() == 0
    assert calls == ["target-a"]
