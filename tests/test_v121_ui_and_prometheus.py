"""Tests for NetSentinel v1.2.1 Web SOC redesign, fresh --demo lifecycle, Prometheus /metrics, and Grafana."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import tempfile

from fastapi.testclient import TestClient

from netsentinel import web
from netsentinel.demo_pcaps import generate_all_pcaps
from netsentinel.metrics import (
    PROMETHEUS_CONTENT_TYPE,
    PrometheusMetricsRenderer,
    escape_label_value,
)
from netsentinel.replay import replay_pcaps, run_demo_replay
from netsentinel.reporting import build_timeline

EXPECTED_METRIC_NAMES = {
    "netsentinel_alerts_total",
    "netsentinel_killchains_total",
    "netsentinel_unique_sources",
    "netsentinel_drift_max_psi",
    "netsentinel_drift_max_ks",
    "netsentinel_drift_status_code",
    "netsentinel_process_rss_bytes",
    "netsentinel_heap_bytes",
    "netsentinel_queue_dropped_total",
    "netsentinel_native_backend_active",
    "netsentinel_native_events_processed_total",
    "netsentinel_native_evictions_total",
}


def test_prometheus_metrics_endpoint_auth_and_exposition_format(monkeypatch):
    """Verify /metrics auth (X-API-Key & Bearer) and valid Prometheus 0.0.4 exposition output."""
    with tempfile.TemporaryDirectory() as tmp:
        log_path = os.path.join(tmp, "alerts.jsonl")
        ml_path = os.path.join(tmp, "ml_status.json")
        sample_alerts = [
            {
                "timestamp": "2026-12-29T12:00:00+00:00",
                "severity": "CRITICAL",
                "mitre": "KILL-CHAIN",
                "source": "198.51.100.10",
                "reason": "Multi-stage attack",
            },
            {
                "timestamp": "2026-12-29T12:00:05+00:00",
                "severity": "HIGH",
                "mitre": "T1046",
                "source": "198.51.100.10",
                "reason": "Port scan",
            },
            {
                "timestamp": "2026-12-29T12:00:08+00:00",
                "severity": "MEDIUM",
                "mitre": "T1071",
                "source": "198.51.100.20",
                "reason": "Jittered beacon",
            },
        ]
        Path(log_path).write_text("\n".join(json.dumps(a) for a in sample_alerts) + "\n", encoding="utf-8")
        Path(ml_path).write_text(
            json.dumps(
                {
                    "available": True,
                    "profile": "lab",
                    "ml_mode": "robust_ensemble",
                    "accelerator_backend": "cpp20",
                    "native_core": {
                        "events_processed": 4200,
                        "source_evictions": 12,
                        "target_evictions": 3,
                    },
                    "drift": {
                        "status": "MODERATE_DRIFT",
                        "max_psi": 0.145,
                        "max_ks": 0.182,
                        "drifted_features": ["pkt_count"],
                        "recalibration_recommended": False,
                        "window_samples": 60,
                    },
                }
            ),
            encoding="utf-8",
        )

        monkeypatch.setattr(web, "ALERTS_PATH", log_path)
        monkeypatch.setattr(web, "ML_STATUS_PATH", ml_path)
        client = TestClient(web.app)

        # Unauthenticated & bad credentials strictly rejected
        assert client.get("/metrics").status_code == 401
        assert client.get("/metrics", headers={"X-API-Key": "wrong"}).status_code == 401
        assert client.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
        assert client.get("/metrics", headers={"Authorization": "Basic dXNlcjpwYXNz"}).status_code == 401

        # Authenticated via X-API-Key and via Authorization: Bearer
        r_key = client.get("/metrics", headers={"X-API-Key": web.API_TOKEN})
        r_bearer = client.get("/metrics", headers={"Authorization": f"Bearer {web.API_TOKEN}"})
        assert r_key.status_code == 200
        assert r_bearer.status_code == 200
        assert r_key.headers["content-type"].startswith("text/plain; version=0.0.4")
        assert PROMETHEUS_CONTENT_TYPE.startswith("text/plain; version=0.0.4")

        body = r_bearer.text
        for name in EXPECTED_METRIC_NAMES:
            assert f"# HELP {name} " in body, f"Missing # HELP for {name}"
            assert f"# TYPE {name} " in body, f"Missing # TYPE for {name}"

        assert 'netsentinel_alerts_total{severity="CRITICAL",mitre_id="KILL-CHAIN"} 1' in body
        assert 'netsentinel_alerts_total{severity="HIGH",mitre_id="T1046"} 1' in body
        assert "netsentinel_killchains_total 1" in body
        assert "netsentinel_unique_sources 2" in body
        assert "netsentinel_drift_max_psi 0.145000" in body
        assert "netsentinel_drift_max_ks 0.182000" in body
        assert "netsentinel_drift_status_code 1" in body
        assert 'netsentinel_native_backend_active{backend="cpp20"} 1' in body
        assert 'netsentinel_native_backend_active{backend="python"} 0' in body
        assert "netsentinel_native_events_processed_total 4200" in body
        assert "netsentinel_native_evictions_total 15" in body


def test_prometheus_label_escaping_and_edge_cases():
    """Verify Prometheus label escaping and resilient rendering on edge/NaN/empty inputs."""
    assert escape_label_value('bad"quote\\slash\nline\r') == 'bad\\"quote\\\\slash\\nline'
    assert escape_label_value(None) == ""

    renderer = PrometheusMetricsRenderer()
    out = renderer.render(
        alerts=[
            "not-a-dict",  # type: ignore[list-item]
            {"severity": 'HIGH"X', "mitre": "T1071\nLINE\\1", "source": "10.0.0.1"},
        ],
        ml_status={
            "drift": {
                "status": "SEVERE_DRIFT",
                "max_psi": float("nan"),
                "max_ks": "invalid",
            }
        },
        system_health={
            "rss_mb": 16.0,
            "heap_current_mb": 4.5,
            "accelerator_backend": "unknown_backend",
            "counters": {"dropped_packets": 7, "dropped_alerts": 2},
            "native_core": {"events_processed": "not_num", "source_evictions": 3, "target_evictions": 1},
        },
    )
    assert 'netsentinel_alerts_total{severity="HIGH\\"X",mitre_id="T1071\\nLINE\\\\1"} 1' in out
    assert "netsentinel_drift_status_code 2" in out
    assert "netsentinel_drift_max_psi 0.000000" in out
    assert "netsentinel_drift_max_ks 0.000000" in out
    assert "netsentinel_queue_dropped_total 9" in out
    assert 'netsentinel_native_backend_active{backend="python"} 1' in out
    assert 'netsentinel_native_backend_active{backend="cpp20"} 0' in out
    assert "netsentinel_native_evictions_total 4" in out

    # Empty defaults emit clean STABLE/UNAVAILABLE and zero counters
    empty_out = renderer.render(alerts=[], ml_status=None, system_health=None)
    assert "netsentinel_drift_status_code -1" in empty_out
    assert "netsentinel_killchains_total 0" in empty_out
    assert "netsentinel_unique_sources 0" in empty_out


def test_grafana_dashboard_and_prometheus_deploy_artifacts():
    """Verify Grafana dashboard JSON, Prometheus scrape template, and Compose monitoring profile."""
    dash_path = Path("deploy/grafana/netsentinel_dashboard.json")
    prom_path = Path("deploy/prometheus/prometheus.yml")
    compose_path = Path("docker-compose.yml")

    assert dash_path.is_file()
    assert prom_path.is_file()

    dash = json.loads(dash_path.read_text(encoding="utf-8"))
    assert dash["title"]
    assert isinstance(dash["panels"], list) and len(dash["panels"]) >= 6

    referenced_metrics: set[str] = set()
    for panel in dash["panels"]:
        for target in panel.get("targets", []):
            expr = str(target.get("expr", ""))
            for match in re.findall(r"netsentinel_[a-z0-9_]+", expr):
                referenced_metrics.add(match)

    assert referenced_metrics, "Grafana dashboard must query netsentinel_* metrics"
    unknown = referenced_metrics - EXPECTED_METRIC_NAMES
    assert not unknown, f"Grafana PromQL references unknown metrics: {unknown}"

    prom_text = prom_path.read_text(encoding="utf-8")
    assert 'metrics_path: "/metrics"' in prom_text
    assert 'type: "Bearer"' in prom_text
    assert "credentials_file:" in prom_text
    assert "NETSENTINEL_API_KEY=" not in prom_text

    compose_text = compose_path.read_text(encoding="utf-8")
    assert "netsentinel-prometheus:" in compose_text
    assert "- monitoring" in compose_text
    assert "deploy/prometheus/prometheus.yml" in compose_text


def test_web_soc_v121_redesign_invariants_and_fresh_demo_reset():
    """Verify redesigned Web SOC HTML/CSS/JS invariants and fresh --demo log reset lifecycle."""
    client = TestClient(web.app)
    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.text

    # 1. Offline & zero-XSS invariants
    assert not re.search(r'<script[^>]+src\s*=\s*["\']https?://', html, re.IGNORECASE)
    assert not re.search(r'<link[^>]+href\s*=\s*["\']https?://', html, re.IGNORECASE)
    script_match = re.search(r"<script>(.*)</script>", html, re.DOTALL)
    assert script_match is not None
    script = script_match.group(1)
    assert "innerHTML" not in script
    assert "outerHTML" not in script
    assert "document.write" not in script
    assert "?token=" not in script

    # 2. v1.2.1 redesign markers: sans/mono split, Export dropdown, active-tactics toggle, human span, filter strip
    for marker in (
        "--sans:",
        "--mono:",
        "tabular-nums",
        "btnExportMenu",
        "exportMenu",
        "btnToggleTactics",
        "Show all tactics",
        "minmax(185px, 1fr)",
        "formatHumanSpan",
        "activeFilters",
        "btnClearFilters",
        "/api/system-health",
    ):
        assert marker in html, f"Missing v1.2.1 UI element/style: {marker}"

    # 3. Fresh --demo lifecycle resets stale 7-hour-old logs (no giant empty gap)
    with tempfile.TemporaryDirectory() as tmp:
        log_path = os.path.join(tmp, "alerts.jsonl")
        cef_path = os.path.join(tmp, "alerts.cef")
        db_path = os.path.join(tmp, "state.db")
        model_path = os.path.join(tmp, "model.joblib")

        stale_alert = {
            "timestamp": "2026-12-29T01:00:00+00:00",
            "severity": "HIGH",
            "mitre": "T1046",
            "source": "198.51.100.250",
            "reason": "Stale alert from 7 hours ago",
        }
        Path(log_path).write_text(json.dumps(stale_alert) + "\n", encoding="utf-8")

        summary = run_demo_replay(
            profile="lab",
            log_path=log_path,
            cef_path=cef_path,
            db_path=db_path,
            model_path=model_path,
            enable_console=False,
        )
        assert summary.alerts_total >= 5
        reloaded = [json.loads(line) for line in Path(log_path).read_text(encoding="utf-8").splitlines() if line.strip()]
        assert all(a.get("source") != "198.51.100.250" for a in reloaded), "--demo must start with fresh logs"
        tl = build_timeline(reloaded, buckets=20)
        assert tl["span_sec"] < 300.0, f"Fresh --demo timeline span should be compact, got {tl['span_sec']}s"

        # 4. Explicit replay_pcaps() preserves existing log append behavior by default (reset_logs=False)
        pcap_dir = os.path.join(tmp, "pcaps")
        pcap_map = generate_all_pcaps(pcap_dir)
        one_pcap = next(iter(pcap_map.values()))
        prior_count = len(reloaded)
        replay_pcaps(
            [one_pcap],
            profile="lab",
            log_path=log_path,
            cef_path=cef_path,
            db_path=db_path,
            model_path=model_path,
            enable_console=False,
        )
        after_append = [json.loads(line) for line in Path(log_path).read_text(encoding="utf-8").splitlines() if line.strip()]
        assert len(after_append) >= prior_count
