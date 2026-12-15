"""Regression tests for the host-side synthetic Tor collector runner."""

import importlib.util
import json
from pathlib import Path
import subprocess


RUNNER_PATH = (
    Path(__file__).resolve().parents[3]
    / "research-onion-collector"
    / "cloudflare_runner.py"
)
SPEC = importlib.util.spec_from_file_location("cloudflare_runner", RUNNER_PATH)
runner = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(runner)


TARGET = {
    "target_id": "nas-synthetic-fixture",
    "source_id": "synthetic-fixtures",
    "onion_origin": "http://qc7ccsu7xnw5jrwyv2epyu6hjndf4hhhx6y55bg5xnpe7azklgjp34ad.onion",
    "start_path": "/research/notice-001.html",
    "allowed_path_prefixes": ["/research"],
    "max_pages": 2,
    "max_depth": 1,
    "max_bytes_per_page": 131072,
    "min_interval_seconds": 5,
}


def collector_result():
    return json.dumps({
        "status": "succeeded",
        "pages_requested": 1,
        "pages_accepted": 1,
        "bytes_received": 610,
        "observations": [],
        "error_code": None,
    })


def test_runner_uses_configured_compose_command_and_explicit_compose_file(monkeypatch):
    captured = {}

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(command, 0, collector_result(), "")

    monkeypatch.setenv("EI_DOCKER_COMPOSE", "sudo -n docker compose")
    monkeypatch.setattr(runner.subprocess, "run", fake_run)

    report, exit_code = runner.run_collector(TARGET)

    command = captured["command"]
    assert command[:7] == [
        "sudo", "-n", "docker", "compose", "-f",
        str(RUNNER_PATH.parent / "docker-compose.yml"), "--profile",
    ][:7]
    assert command[7:10] == ["manual", "run", "--rm"]
    assert "-T" in command
    assert command[-1] == "collector"
    assert captured["kwargs"]["cwd"] == RUNNER_PATH.parent
    assert report["status"] == "succeeded"
    assert exit_code == 0


def test_runner_reports_collector_stderr_and_fails_nonzero_exit(
    monkeypatch, capsys
):
    diagnostic = "compose could not start collector"

    def fake_run(command, **kwargs):
        return subprocess.CompletedProcess(command, 1, collector_result(), diagnostic)

    monkeypatch.setenv("EI_DOCKER_COMPOSE", "docker compose")
    monkeypatch.setattr(runner.subprocess, "run", fake_run)

    report, exit_code = runner.run_collector(TARGET)

    captured = capsys.readouterr()
    assert exit_code == 1
    assert report["status"] == "failed"
    assert report["error_code"] == "collector_execution_failed"
    assert diagnostic in captured.err


def test_runner_fails_clearly_when_compose_file_is_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(runner, "ROOT", tmp_path)
    monkeypatch.setenv("EI_DOCKER_COMPOSE", "docker compose")

    try:
        runner.run_collector(TARGET)
    except RuntimeError as exc:
        assert str(exc) == "Docker Compose file not found: docker-compose.yml"
    else:
        raise AssertionError("Expected missing Compose file to fail closed")
