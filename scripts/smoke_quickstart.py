"""Single-path quick-start smoke test matching the README verification steps."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from typing import Any, Dict, Optional

import httpx

SAMPLE_ALERT_PAYLOAD: Dict[str, Any] = {
    "status": "firing",
    "alerts": [
        {
            "status": "firing",
            "labels": {
                "alertname": "PodHighCpuUsage",
                "service": "frontend",
                "namespace": "boutique",
                "severity": "critical",
            },
            "annotations": {
                "summary": "High CPU usage detected on frontend pod",
                "description": "CPU usage has exceeded 90% for 2 minutes.",
            },
            "startsAt": "2026-01-01T00:00:00Z",
        }
    ],
}


def run_docker_seed_checks() -> None:
    """Execute the README Docker initialization & prompt validation checks."""
    commands = [
        [
            "docker",
            "exec",
            "aegis-api",
            "aegis",
            "init",
            "--helm-dir",
            "/app/charts/online-boutique",
            "--namespace",
            "boutique",
        ],
        ["docker", "exec", "aegis-api", "aegis", "seed", "prompts"],
    ]
    for cmd in commands:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise RuntimeError(f"Command failed ({' '.join(cmd)}): {res.stderr or res.stdout}")


def run_smoke(
    api_url: str,
    api_key: str,
    timeout: float = 10.0,
    client: Optional[httpx.Client] = None,
) -> Dict[str, Any]:
    """Run health, readiness, system status, and README sample alert ingestion checks."""
    base = api_url.rstrip("/")
    headers = {"X-API-Key": api_key} if api_key else {}
    owns_client = client is None
    http_client = client or httpx.Client(timeout=timeout)
    try:
        health_resp = http_client.get(f"{base}/v1/health")
        if health_resp.status_code != 200:
            raise RuntimeError(f"/v1/health returned {health_resp.status_code}: {health_resp.text}")

        ready_resp = http_client.get(f"{base}/v1/ready")
        if ready_resp.status_code != 200 or ready_resp.json().get("status") != "ready":
            raise RuntimeError(f"/v1/ready failed ({ready_resp.status_code}): {ready_resp.text}")

        status_resp = http_client.get(f"{base}/v1/system/status", headers=headers)
        if status_resp.status_code != 200:
            raise RuntimeError(f"/v1/system/status failed ({status_resp.status_code}): {status_resp.text}")

        ingest_resp = http_client.post(
            f"{base}/v1/alerts/ingest",
            headers=headers,
            json=SAMPLE_ALERT_PAYLOAD,
        )
        if ingest_resp.status_code != 200 or ingest_resp.json().get("status") != "queued":
            raise RuntimeError(f"/v1/alerts/ingest failed ({ingest_resp.status_code}): {ingest_resp.text}")

        return {
            "health": health_resp.json(),
            "ready": ready_resp.json(),
            "system_status": status_resp.json(),
            "ingest": ingest_resp.json(),
        }
    finally:
        if owns_client:
            http_client.close()


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify Aegis quick-start endpoints and sample alert ingestion.")
    parser.add_argument("--api-url", default="http://127.0.0.1:8080", help="Base URL of Aegis API server")
    parser.add_argument(
        "--api-key",
        default=(os.getenv("AEGIS_API_KEY") or ""),
        help="API key sent via X-API-Key header",
    )
    parser.add_argument(
        "--docker",
        action="store_true",
        help="Also run docker exec topology init & prompt seed validation",
    )
    args = parser.parse_args(argv)

    try:
        if args.docker:
            run_docker_seed_checks()
        result = run_smoke(api_url=args.api_url, api_key=args.api_key)
    except Exception as exc:
        print(f"[FAIL] Quickstart smoke check failed: {exc}", file=sys.stderr)
        return 1

    print(
        f"[PASS] Quickstart smoke passed: ready={result['ready'].get('status')}, "
        f"stream_id={result['ingest'].get('stream_id')}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

