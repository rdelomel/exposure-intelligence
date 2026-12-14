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
        "onion_origin": "http://ei-research-example.onion",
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
