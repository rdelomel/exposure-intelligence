"""NAS host-side bridge between the isolated Tor collector and Cloudflare D1 API.

Run this on the NAS host, not inside the collector container. The host makes the
HTTPS control-plane calls; the collector container remains on its isolated Docker
network and can reach onion services only through the Tor SOCKS sidecar.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
from uuid import uuid4


ROOT = Path(__file__).resolve().parent
MAX_API_RESPONSE = 1_048_576
ERROR_CODE = re.compile(r"^[a-z0-9_]{1,80}$")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def required_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing environment variable: {name}")
    return value


def control_plane_base() -> str:
    value = required_env("EI_CONTROL_PLANE_URL")
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https" or not parsed.hostname
        or parsed.username is not None or parsed.password is not None
        or parsed.path not in ("", "/") or parsed.query or parsed.fragment
    ):
        raise RuntimeError("EI_CONTROL_PLANE_URL must be an HTTPS origin without a path")
    return value.rstrip("/")


def api_request(method: str, path: str, payload: dict | None = None):
    base = control_plane_base()
    token = required_env("EI_CONTROL_PLANE_TOKEN")
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
	"User-Agent": "curl/8.0",
    }
    access_id = os.getenv("CF_ACCESS_CLIENT_ID", "").strip()
    access_secret = os.getenv("CF_ACCESS_CLIENT_SECRET", "").strip()
    if bool(access_id) != bool(access_secret):
        raise RuntimeError("Both Cloudflare Access service-token values must be supplied")
    if access_id:
        headers["CF-Access-Client-Id"] = access_id
        headers["CF-Access-Client-Secret"] = access_secret

    body = None
    if payload is not None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = Request(base + path, data=body, headers=headers, method=method)
    try:
        with urlopen(request, timeout=25) as response:
            raw = response.read(MAX_API_RESPONSE + 1)
            if len(raw) > MAX_API_RESPONSE:
                raise RuntimeError("Cloudflare API response exceeded the size limit")
            return json.loads(raw.decode("utf-8"))
    except HTTPError as exc:
        if exc.code == 423 and path.endswith("/targets"):
            return {"disabled": True, "targets": [], "count": 0}
        raise RuntimeError(f"Cloudflare API returned HTTP {exc.code}") from None
    except (URLError, TimeoutError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Cloudflare API request failed: {type(exc).__name__}") from None


def extract_collector_json(stdout: str) -> dict:
    decoder = json.JSONDecoder()
    for offset in range(len(stdout) - 1, -1, -1):
        if stdout[offset] != "{":
            continue
        try:
            value, _ = decoder.raw_decode(stdout[offset:])
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict) and "pages_requested" in value and "observations" in value:
            return value
    raise RuntimeError("Collector did not return its expected JSON result")


def run_collector(target: dict, *, include_source_url: bool = False) -> tuple[dict, int]:
    started_at = now_iso()
    command = shlex.split(os.getenv("EI_DOCKER_COMPOSE", "docker compose"))
    if not command:
        raise RuntimeError("EI_DOCKER_COMPOSE must name a command")
    compose_file = ROOT / "docker-compose.yml"
    if not compose_file.is_file():
        raise RuntimeError("Docker Compose file not found: docker-compose.yml")
    command.extend(["-f", str(compose_file), "--profile", "manual", "run", "--rm", "-T"])
    environment = {
        "EI_ONION_ORIGIN": target["onion_origin"],
        "EI_START_PATH": target["start_path"],
        "EI_PARSER_PROFILE": target.get("parser_profile", "ei_meta_v1"),
        "EI_PARSER_CONFIG_JSON": json.dumps(target.get("parser_config", {}), separators=(",", ":")),
        "EI_ALLOWED_PATH_PREFIXES_JSON": json.dumps(
            target["allowed_path_prefixes"], separators=(",", ":")
        ),
        "EI_MAX_PAGES": str(target["max_pages"]),
        "EI_MAX_DEPTH": str(target["max_depth"]),
        "EI_MAX_BYTES_PER_PAGE": str(target["max_bytes_per_page"]),
        "EI_MIN_INTERVAL_SECONDS": str(target["min_interval_seconds"]),
        "EI_TARGET_ID": target["target_id"],
        "EI_SOURCE_ID": target["source_id"],
        "EI_APPROVED_FOR_THIS_RUN": "true",
        "TOR_SOCKS_PROXY_URL": "socks5://tor:9050",
    }
    for key, value in environment.items():
        command.extend(["-e", f"{key}={value}"])
    command.append("collector")

    timed_out = False
    try:
        completed = subprocess.run(
            command, cwd=ROOT, text=True, capture_output=True, check=False,
            timeout=int(os.getenv("EI_COLLECTOR_TIMEOUT_SECONDS", "1200")),
        )
        completed_returncode = completed.returncode
        stdout = completed.stdout
        if completed_returncode != 0 and completed.stderr:
            diagnostic = completed.stderr.strip()[-1200:]
            if diagnostic:
                print(f"Collector container command failed: {diagnostic}", file=sys.stderr)
    except subprocess.TimeoutExpired:
        timed_out = True
        completed_returncode = 124
        stdout = ""

    completed_at = now_iso()
    if timed_out:
        result = {
            "status": "failed", "pages_requested": 0, "pages_accepted": 0,
            "bytes_received": 0, "observations": [],
            "error_code": "collector_timeout",
        }
    else:
        try:
            result = extract_collector_json(stdout)
        except RuntimeError:
            result = {
                "status": "failed", "pages_requested": 0, "pages_accepted": 0,
                "bytes_received": 0, "observations": [],
                "error_code": "collector_execution_failed",
            }

    status = result.get("status")
    if status not in {"succeeded", "partial", "failed", "skipped"}:
        status = "failed"
    error_code = result.get("error_code")
    if error_code is not None and (
        not isinstance(error_code, str) or not ERROR_CODE.fullmatch(error_code)
    ):
        error_code = "collector_execution_failed"
    if completed_returncode != 0 and status == "succeeded":
        status = "failed"
        error_code = "collector_execution_failed"

    observations = []
    for item in result.get("observations", []):
        observation = {
            "source_reference": item["source_reference"],
            "document_fingerprint": item["document_fingerprint"],
            "incident_type": item["incident_type"],
            "incident_date": item.get("incident_date"),
        }
        if include_source_url:
            observation["source_url"] = item["source_url"]
        observations.append(observation)

    report = {
        "run_id": str(uuid4()),
        "target_id": target["target_id"],
        "started_at": started_at,
        "completed_at": completed_at,
        "status": status,
        "pages_requested": int(result.get("pages_requested", 0)),
        "pages_accepted": int(result.get("pages_accepted", 0)),
        "bytes_received": int(result.get("bytes_received", 0)),
        "error_code": error_code,
        "observations": observations,
    }
    return report, completed_returncode


def run_owned_fixture() -> tuple[dict, int]:
    """Run only the repository-owned synthetic onion fixture."""
    target = {
        "target_id": "nas-synthetic-fixture",
        "source_id": "synthetic-fixtures",
        "onion_origin": "http://qc7ccsu7xnw5jrwyv2epyu6hjndf4hhhx6y55bg5xnpe7azklgjp34ad.onion",
        "start_path": "/research/notice-001.html",
        "allowed_path_prefixes": ["/research"],
        "max_pages": 2, "max_depth": 1, "max_bytes_per_page": 131072,
        "min_interval_seconds": 5,
    }
    return run_collector(target)


def fixture_main() -> int:
    """Run the fixed fixture once, then submit metadata to the dedicated fixture endpoint."""
    report, collector_exit = run_owned_fixture()
    receipt = api_request("POST", "/internal/v1/research/fixture-runs", report)
    print(
        f"Synthetic fixture: {report['status']}; pages={report['pages_accepted']}/{report['pages_requested']}; "
        f"observations={len(report['observations'])}; persisted={receipt.get('persisted', False)}; "
        f"already_recorded={receipt.get('already_recorded', False)}"
    )
    return 1 if collector_exit != 0 or report["status"] not in {"succeeded", "skipped"} else 0

def incident_api_request(method: str, path: str, payload: dict | None = None):
    """Call the incident queue using its separate service credential."""
    base = control_plane_base()
    token = required_env("EI_INCIDENT_RESEARCH_TOKEN")
    if len(token) < 32:
        raise RuntimeError("EI_INCIDENT_RESEARCH_TOKEN must contain at least 32 characters")
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "User-Agent": "ExposureIntelligence-TorIncidentWorker/1.0",
    }
    access_id = os.getenv("CF_ACCESS_CLIENT_ID", "").strip()
    access_secret = os.getenv("CF_ACCESS_CLIENT_SECRET", "").strip()
    if bool(access_id) != bool(access_secret):
        raise RuntimeError("Both Cloudflare Access service-token values must be supplied")
    if access_id:
        headers["CF-Access-Client-Id"] = access_id
        headers["CF-Access-Client-Secret"] = access_secret
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8") if payload is not None else None
    if body is not None:
        headers["Content-Type"] = "application/json"
    request = Request(base + path, data=body, headers=headers, method=method)
    try:
        with urlopen(request, timeout=25) as response:
            raw = response.read(MAX_API_RESPONSE + 1)
            if len(raw) > MAX_API_RESPONSE:
                raise RuntimeError("Incident API response exceeded the size limit")
            return json.loads(raw.decode("utf-8"))
    except HTTPError as exc:
        raise RuntimeError(f"Incident API returned HTTP {exc.code}") from None
    except (URLError, TimeoutError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Incident API request failed: {type(exc).__name__}") from None


def incident_queue_main() -> int:
    """Consume only source IDs granted by the task claim and current Tor approvals."""
    targets_response = api_request("GET", "/internal/v1/research/targets")
    if targets_response.get("disabled"):
        print("Tor research collection is disabled. Dark-web incident tasks were not claimed.")
        return 0
    targets = targets_response.get("targets")
    if not isinstance(targets, list):
        raise RuntimeError("Cloudflare returned an invalid Tor target list")

    tasks_response = incident_api_request(
        "GET", "/internal/v1/incident-investigations/tasks?channel=dark_web&status=queued&limit=20"
    )
    tasks = tasks_response.get("tasks")
    if not isinstance(tasks, list):
        raise RuntimeError("Cloudflare returned an invalid dark-web task list")

    worker_id = os.getenv("EI_DARK_WEB_WORKER_ID", "nas-tor-worker-01")
    failures = 0
    for task in tasks:
        task_id = task.get("task_id")
        if not isinstance(task_id, str):
            failures += 1
            continue
        try:
            claim = incident_api_request(
                "POST", f"/internal/v1/incident-investigations/tasks/{task_id}/claim",
                {"worker_id": worker_id},
            )
        except RuntimeError:
            # Another worker may have won the claim, or all sources may be
            # unavailable. Do not submit a result for a task we did not claim.
            continue

        allowed_source_ids = claim.get("allowed_source_ids")
        if (not isinstance(allowed_source_ids, list)
                or any(not isinstance(value, str) or not value for value in allowed_source_ids)):
            try:
                incident_api_request(
                    "POST", f"/internal/v1/incident-investigations/tasks/{task_id}/results",
                    {
                        "worker_id": worker_id,
                        "status": "failed",
                        "error_code": "invalid_claim_response",
                        "observations": [],
                    },
                )
            except RuntimeError:
                failures += 1
            continue

        # Revalidate the global Tor kill switch and the exact target approval
        # immediately before every collector process, not just once per task.
        observations = []
        targets_run = 0
        errors = []
        for source_id in allowed_source_ids:
            current = api_request("GET", "/internal/v1/research/targets")
            if current.get("disabled"):
                errors.append("tor_research_disabled")
                break
            target_rows = current.get("targets", [])
            if not isinstance(target_rows, list):
                errors.append("invalid_target_catalogue")
                break
            target = next(
                (item for item in target_rows
                 if isinstance(item, dict) and item.get("source_id") == source_id),
                None,
            )
            if not target:
                errors.append("approved_source_has_no_current_tor_target")
                continue

            targets_run += 1
            report, collector_exit = run_collector(target, include_source_url=True)
            if report["status"] != "succeeded" or collector_exit != 0:
                errors.append(report.get("error_code") or "collector_failed")
            for item in report.get("observations", []):
                incident_type = item.get("incident_type", "other")
                threat_claim = incident_type in {"ransomware_claim", "dataset_advertisement"}
                observations.append({
                    "source_id": source_id,
                    "source_reference": item["source_reference"],
                    "source_url": item["source_url"],
                    "title": f"Approved onion source metadata: {incident_type}",
                    "evidence_type": "threat_actor_claim" if threat_claim else "other",
                    "reported_status": "unverified_claim" if threat_claim else "unknown",
                    "incident_date": item.get("incident_date"),
                    "data_categories": ["unknown"],
                    "confidence": 15,
                    "observed_at": now_iso(),
                })
                if len(observations) >= 20:
                    errors.append("observation_limit_reached")
                    break
            if len(observations) >= 20:
                break
        if not allowed_source_ids and not errors:
            errors.append("no_sources_granted")
        status = "completed" if not errors else ("partial" if observations else "failed")
        error_code = None if status == "completed" else re.sub(
            r"[^a-z0-9_]", "_", errors[0].lower()
        )[:80]
        try:
            receipt = incident_api_request(
                "POST", f"/internal/v1/incident-investigations/tasks/{task_id}/results",
                {
                    "worker_id": worker_id,
                    "status": status,
                    "error_code": error_code,
                    "observations": observations[:20],
                },
            )
            print(
                f"Dark-web task {task_id}: {status}; observations="
                f"{receipt.get('observations_inserted', 0)}; targets={targets_run}"
            )
        except RuntimeError as exc:
            print(f"Dark-web task {task_id}: result submission failed ({exc})", file=sys.stderr)
            failures += 1
    return 1 if failures else 0

def main() -> int:
    targets_response = api_request("GET", "/internal/v1/research/targets")
    if targets_response.get("disabled"):
        print("Tor research collection is disabled by Cloudflare. No collector was started.")
        return 0

    targets = targets_response.get("targets")
    if not isinstance(targets, list):
        raise RuntimeError("Cloudflare returned an invalid target list")
    if not targets:
        print("No currently approved Tor research targets. No collector was started.")
        return 0

    failures = 0
    for original_target in targets:
        refreshed = api_request("GET", "/internal/v1/research/targets")
        if refreshed.get("disabled"):
            print("Tor research collection was disabled. Stopping before the next target.")
            break

        current_targets = refreshed.get("targets")
        if not isinstance(current_targets, list):
            raise RuntimeError("Cloudflare returned an invalid refreshed target list")

        target = next(
            (item for item in current_targets
             if item.get("target_id") == original_target.get("target_id")),
            None,
        )
        if target is None:
            print(f"Target {original_target.get('target_id')}: no longer approved; skipping.")
            continue

        report, collector_exit = run_collector(target)
        try:
            receipt = api_request("POST", "/internal/v1/research/runs", report)
        except RuntimeError as exc:
            print(f"Target {target['target_id']}: collection completed but report failed ({exc})")
            failures += 1
            continue
        print(
            f"Target {target['target_id']}: {report['status']}; "
            f"pages={report['pages_accepted']}/{report['pages_requested']}; "
            f"observations={len(report['observations'])}; "
            f"persisted={receipt.get('persisted', False)}"
        )
        if collector_exit != 0 or report["status"] not in {"succeeded", "skipped"}:
            failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--fixture-once"]:
            raise SystemExit(fixture_main())
        if sys.argv[1:] == ["--incident-queue"]:
            raise SystemExit(incident_queue_main())
        if sys.argv[1:]:
            raise RuntimeError("Supported arguments: --fixture-once, --incident-queue")
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"Research runner stopped: {exc}", file=sys.stderr)
        raise SystemExit(1)
