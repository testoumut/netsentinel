import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile

from fastapi.testclient import TestClient

import netsentinel.web as web_mod
from netsentinel.replay import run_demo_replay
from netsentinel.reporting import (
    IncidentReportGenerator,
    build_mitre_matrix,
    build_timeline,
    load_alerts_from_source,
    sanitize_markdown,
)
from netsentinel.state import StateStore
from netsentinel.suricata import SuricataEveIngestor


def test_incident_report_generator_markdown_json_and_sanitization():
    """Verify report schema, tactic mapping, chronological ordering, recommendations, and Markdown injection defense."""
    alerts = [
        {
            "timestamp": "2026-12-28T10:05:00+00:00",
            "source": "198.51.100.77",
            "hostname": "[evil-link](http://evil.test)",
            "mac": "aa:bb:cc:dd:ee:ff",
            "vendor": "TestVendor",
            "os_guess": "Linux",
            "severity": "CRITICAL",
            "mitre": "KILL-CHAIN",
            "action": "ALERT ONLY",
            "reason": "Multi-stage intrusion | <script>alert(1)</script>\n# Injected Heading",
        },
        {
            "timestamp": "2026-12-28T10:00:00+00:00",
            "source": "198.51.100.77",
            "hostname": "scanner.test",
            "mac": "aa:bb:cc:dd:ee:ff",
            "vendor": "TestVendor",
            "os_guess": "Linux",
            "severity": "HIGH",
            "mitre": "T1046",
            "action": "ALERT ONLY",
            "reason": "Instant Port Scan (20 unique ports; SYN=20)",
        },
        {
            "timestamp": "2026-12-28T10:02:00+00:00",
            "source": "198.51.100.77",
            "hostname": "scanner.test",
            "mac": "aa:bb:cc:dd:ee:ff",
            "vendor": "TestVendor",
            "os_guess": "Linux",
            "severity": "HIGH",
            "mitre": "T1071.004",
            "action": "ALERT ONLY",
            "reason": "IOC Match (domain): [click](https://phish.test)",
        },
        {
            "timestamp": "2026-12-28T10:03:00+00:00",
            "source": "10.0.0.99",
            "hostname": "pivot.lan",
            "mac": "11:22:33:44:55:66",
            "vendor": "TestVendor",
            "os_guess": "Linux",
            "severity": "HIGH",
            "mitre": "T1059",
            "action": "ALERT ONLY",
            "reason": "Custom Rule [NS-CUSTOM-001]: Reverse-shell listener port 4444",
        },
    ]
    ml_status = {
        "available": True,
        "profile": "strict",
        "ml_mode": "robust_ensemble",
        "fpr_budget_alpha": 0.02,
        "ensemble_weight": 0.5,
        "drift": {
            "status": "SEVERE_DRIFT",
            "max_psi": 1.24,
            "max_ks": 0.61,
            "drifted_features": ["pkt_count", "avg_pkt_size"],
            "recalibration_recommended": True,
            "window_samples": 100,
        },
    }

    gen = IncidentReportGenerator()
    report = gen.build_report(alerts, ml_status=ml_status)

    es = report["executive_summary"]
    assert es["total_alerts"] == 4
    assert es["severity_distribution"]["CRITICAL"] == 1
    assert es["severity_distribution"]["HIGH"] == 3
    assert es["unique_sources"] == 2
    assert es["kill_chains_triggered"] == 1
    assert es["ioc_hits"] == 1
    assert es["custom_rule_hits"] == 1
    assert es["time_window_start_utc"] == "2026-12-28T10:00:00+00:00"
    assert es["time_window_end_utc"] == "2026-12-28T10:05:00+00:00"

    # Kill-chain host ranked first & events ordered chronologically (10:00 -> 10:02 -> 10:05)
    assert report["top_sources"][0]["source"] == "198.51.100.77"
    assert report["top_sources"][0]["has_kill_chain"] is True
    ev_times = [e["timestamp"] for e in report["top_sources"][0]["events"]]
    assert ev_times == sorted(ev_times)

    # Containment recommendations include KILL-CHAIN, T1046, T1071, T1059, and DRIFT
    recs_joined = "\n".join(report["containment_recommendations"])
    assert "[KILL-CHAIN]" in recs_joined
    assert "[DRIFT]" in recs_joined
    assert "[T1071]" in recs_joined

    # JSON roundtrip valid
    parsed_json = json.loads(gen.render_json(report))
    assert parsed_json["executive_summary"]["total_alerts"] == 4

    # Markdown sanitization neutralizes links, HTML tags, pipe breaks, and injected headings
    md = gen.render_markdown(report)
    assert "# NetSentinel Incident Report" in md
    assert "[evil-link](http://evil.test)" not in md
    assert "[click](https://phish.test)" not in md
    assert "<script>" not in md
    assert "\n# Injected Heading" not in md
    assert r"\[click\]\(https://phish.test\)" in md
    assert "&lt;script&gt;" in md
    assert sanitize_markdown("a|b\nc") == r"a\|b c"


def test_load_alerts_resilience_empty_malformed_jsonl_and_sqlite():
    """Verify report loader tolerates missing files, empty files, malformed JSONL, and SQLite DBs."""
    with tempfile.TemporaryDirectory() as tmp:
        # 1. Missing file
        a_miss, m_miss = load_alerts_from_source(os.path.join(tmp, "nope.jsonl"))
        assert a_miss == [] and m_miss["source_type"] == "missing"

        # 2. Empty JSONL
        empty_path = os.path.join(tmp, "empty.jsonl")
        open(empty_path, "w", encoding="utf-8").close()
        a_emp, _ = load_alerts_from_source(empty_path)
        assert a_emp == []

        # 3. Malformed JSONL mixed with valid line
        bad_path = os.path.join(tmp, "mixed.jsonl")
        with open(bad_path, "w", encoding="utf-8") as f:
            f.write("{broken json\n")
            f.write("\n")
            f.write(json.dumps({"timestamp": "2026-12-28T10:00:00Z", "source": "10.0.0.1", "severity": "LOW", "mitre": "T1046", "reason": "ok"}) + "\n")
            f.write('"not_a_dict"\n')
        a_mix, m_mix = load_alerts_from_source(bad_path)
        assert len(a_mix) == 1
        assert m_mix["malformed_lines"] == 2

        # 4. NetSentinel state.db (only port_events table) does not crash
        state_db = os.path.join(tmp, "state.db")
        with StateStore(state_db) as st:
            st.record_events([(1_700_000_000.0, "10.0.0.5", 22)])
        a_st, m_st = load_alerts_from_source(state_db)
        assert a_st == []
        assert m_st["source_type"] == "sqlite"
        assert m_st["sqlite_port_events"] == 1

        # 5. SQLite DB with an alerts table loads cleanly
        alerts_db = os.path.join(tmp, "alerts.db")
        conn = sqlite3.connect(alerts_db)
        conn.execute("CREATE TABLE alerts (timestamp TEXT, source TEXT, severity TEXT, mitre TEXT, reason TEXT)")
        conn.execute("INSERT INTO alerts VALUES ('2026-12-28T12:00:00Z', '10.1.2.3', 'HIGH', 'T1110', 'SSH burst')")
        conn.commit()
        conn.close()
        a_db, m_db = load_alerts_from_source(alerts_db)
        assert m_db["source_type"] == "sqlite"
        assert len(a_db) == 1 and a_db[0]["mitre"] == "T1110"

        # Empty timeline & matrix helpers safe
        assert build_timeline([], buckets=10)["buckets"] == []
        assert build_mitre_matrix([])["unique_techniques"] == 0


def test_web_soc_v090_endpoints_auth_and_real_replay_data(monkeypatch):
    """Verify API-key auth enforcement and real response schemas across all new Web SOC endpoints."""
    with tempfile.TemporaryDirectory() as tmp:
        log_path = os.path.join(tmp, "alerts.jsonl")
        cef_path = os.path.join(tmp, "alerts.cef")
        db_path = os.path.join(tmp, "state.db")

        ingestor = SuricataEveIngestor(
            profile="balanced",
            ioc_feeds=["sample_pcaps/sample_iocs.json"],
            rule_paths=["sample_pcaps/sample_rules.json"],
            log_path=log_path,
            cef_path=cef_path,
            db_path=db_path,
            dry_run_ips=True,
            write_logs=True,
        )
        summary = ingestor.ingest_file("sample_pcaps/sample_eve.json")
        assert summary.alerts_total >= 5
        assert summary.kill_chains >= 1

        monkeypatch.setattr(web_mod, "ALERTS_PATH", log_path)
        monkeypatch.setattr(web_mod, "ML_STATUS_PATH", os.path.join(tmp, "ml_status.json"))
        client = TestClient(web_mod.app)
        valid_headers = {"X-API-Key": web_mod.API_TOKEN}
        bad_headers = {"X-API-Key": "wrong-key-value"}

        # 1. Health endpoint works without auth and leaks no secrets/alerts
        hz = client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["status"] == "ok"
        assert "alerts" not in hz.json()

        # 2. All new /api/* endpoints strictly require valid X-API-Key
        protected_urls = [
            "/api/mitre-matrix",
            "/api/timeline?buckets=12",
            "/api/ml-status",
            "/api/report?format=markdown",
            "/api/report?format=json",
        ]
        for url in protected_urls:
            assert client.get(url).status_code == 401, f"Missing auth should fail on {url}"
            assert client.get(url, headers=bad_headers).status_code == 401, f"Wrong auth should fail on {url}"

        # 3. /api/mitre-matrix schema & content
        m_res = client.get("/api/mitre-matrix", headers=valid_headers)
        assert m_res.status_code == 200
        m_data = m_res.json()
        assert m_data["total_alerts"] == summary.alerts_total
        assert m_data["unique_techniques"] >= 4
        tactic_map = {t["tactic"]: {x["id"]: x for x in t["techniques"]} for t in m_data["tactics"]}
        assert "KILL-CHAIN" in tactic_map["Correlation"]
        assert "T1071.004" in tactic_map["Command and Control"]

        # 4. /api/timeline schema & exact total preservation
        t_res = client.get("/api/timeline?buckets=12", headers=valid_headers)
        assert t_res.status_code == 200
        t_data = t_res.json()
        assert len(t_data["buckets"]) == 12
        assert t_data["total_alerts"] == summary.alerts_total
        assert sum(b["total"] for b in t_data["buckets"]) == t_data["total_alerts"]

        # 5. /api/ml-status live snapshot & missing-file fallback
        ml_res = client.get("/api/ml-status", headers=valid_headers)
        assert ml_res.status_code == 200
        ml_data = ml_res.json()
        assert ml_data["available"] is True
        assert ml_data["profile"] == "balanced"
        assert ml_data["ioc_indicators"] > 0
        assert ml_data["custom_rules"] > 0
        assert ml_data["drift"]["status"] == "STABLE"

        # 6. /api/report?format=markdown & json + invalid format 400
        md_res = client.get("/api/report?format=markdown", headers=valid_headers)
        assert md_res.status_code == 200
        assert "text/markdown" in md_res.headers["content-type"]
        assert 'filename="netsentinel_incident_report.md"' in md_res.headers["content-disposition"]
        assert "# NetSentinel Incident Report" in md_res.text
        assert "KILL-CHAIN" in md_res.text

        js_res = client.get("/api/report?format=json", headers=valid_headers)
        assert js_res.status_code == 200
        assert 'filename="netsentinel_incident_report.json"' in js_res.headers["content-disposition"]
        js_body = js_res.json()
        assert js_body["executive_summary"]["kill_chains_triggered"] >= 1
        assert js_body["executive_summary"]["ioc_hits"] >= 1

        assert client.get("/api/report?format=xml", headers=valid_headers).status_code == 400

        # Fallback when ml_status.json does not exist
        monkeypatch.setattr(web_mod, "ML_STATUS_PATH", os.path.join(tmp, "missing_ml.json"))
        fb_res = client.get("/api/ml-status", headers=valid_headers)
        assert fb_res.status_code == 200
        assert fb_res.json()["available"] is False
        assert fb_res.json()["drift"]["status"] == "UNAVAILABLE"


def test_web_soc_html_xss_hygiene_and_offline_compliance():
    """Verify Web SOC HTML is 100% offline, uses zero innerHTML, and never puts API keys in URLs."""
    client = TestClient(web_mod.app)
    res = client.get("/")
    assert res.status_code == 200
    html = res.text

    # No external CDN scripts or stylesheets
    assert not re.search(r'<script[^>]+src\s*=\s*["\']https?://', html, re.IGNORECASE)
    assert not re.search(r'<link[^>]+href\s*=\s*["\']https?://', html, re.IGNORECASE)

    # Extract script body and enforce strict XSS & token hygiene
    script_match = re.search(r"<script>(.*)</script>", html, re.DOTALL)
    assert script_match is not None
    script = script_match.group(1)
    assert "innerHTML" not in script, "Web SOC JS must use safe DOM APIs (textContent/createElement), never innerHTML"
    assert "outerHTML" not in script
    assert "document.write" not in script
    assert "?token=" not in script, "Web SOC JS must never leak API tokens in URL query strings"

    # Verify showcase UI elements & authenticated API wiring exist
    for expected in (
        "Export Markdown Report",
        "Export JSON Report",
        "MITRE ATT&amp;CK COVERAGE MATRIX",
        "ALERT TIMELINE",
        "kpiDriftBadge",
        "/api/mitre-matrix",
        "/api/timeline",
        "/api/ml-status",
        "/api/report",
    ):
        assert expected in html


def test_docker_and_compose_security_and_structure():
    """Verify Dockerfile, .dockerignore, and docker-compose.yml meet non-root & sidecar hardening rules."""
    with open(".dockerignore", "r", encoding="utf-8") as f:
        dignore = f.read()
    for entry in (".git", "venv", "logs", ".pytest_cache"):
        assert entry in dignore

    with open("Dockerfile", "r", encoding="utf-8") as f:
        df = f.read()
    assert "FROM python:3.12-slim" in df
    assert "USER netsentinel" in df
    assert "HEALTHCHECK" in df
    assert "/healthz" in df
    assert "EXPOSE 8000" in df
    assert "NETSENTINEL_API_KEY=" not in df, "Dockerfile must never hardcode API keys"

    with open("docker-compose.yml", "r", encoding="utf-8") as f:
        compose_raw = f.read()

    assert "netsentinel-demo:" in compose_raw
    assert "netsentinel-suricata-sidecar:" in compose_raw
    assert "no-new-privileges:true" in compose_raw
    assert "NET_RAW" not in compose_raw
    assert ":/data/suricata:ro" in compose_raw
    assert "/data/suricata/eve.json" in compose_raw
    assert "127.0.0.1:8000:8000" in compose_raw

    try:
        import yaml  # type: ignore[import-not-found]
    except ImportError:
        yaml = None

    if yaml is not None:
        parsed = yaml.safe_load(compose_raw)
        services = parsed["services"]
        assert "netsentinel-demo" in services
        assert "profiles" not in services["netsentinel-demo"]
        assert "sidecar" in services["netsentinel-suricata-sidecar"]["profiles"]
        assert "ALL" in services["netsentinel-demo"]["cap_drop"]
        assert "ALL" in services["netsentinel-suricata-sidecar"]["cap_drop"]


def test_cli_demo_replay_and_reporting_exporter_end_to_end():
    """Run real rootless --demo replay and export both Markdown and JSON reports via CLI."""
    with tempfile.TemporaryDirectory() as tmp:
        log_path = os.path.join(tmp, "alerts.jsonl")
        cef_path = os.path.join(tmp, "alerts.cef")
        db_path = os.path.join(tmp, "state.db")
        md_out = os.path.join(tmp, "incident_report.md")
        json_out = os.path.join(tmp, "incident_report.json")

        summary = run_demo_replay(
            profile="lab",
            log_path=log_path,
            cef_path=cef_path,
            db_path=db_path,
            model_path=os.path.join(tmp, "demo_model.joblib"),
            enable_console=False,
        )
        assert summary.alerts_total >= 5
        assert os.path.isfile(os.path.join(tmp, "ml_status.json"))

        for fmt, out_path in (("md", md_out), ("json", json_out)):
            proc = subprocess.run(
                [sys.executable, "-m", "netsentinel.reporting", "--alerts", log_path, "--format", fmt, "--out", out_path],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0, f"reporting CLI failed ({fmt}): {proc.stderr}"
            assert os.path.isfile(out_path) and os.path.getsize(out_path) > 100

        with open(md_out, "r", encoding="utf-8") as f:
            md_text = f.read()
        assert "# NetSentinel Incident Report" in md_text
        assert "## 2. MITRE ATT&CK Coverage Breakdown" in md_text
        assert "robust_ensemble" in md_text

        with open(json_out, "r", encoding="utf-8") as f:
            j_data = json.load(f)
        assert j_data["executive_summary"]["total_alerts"] == summary.alerts_total
        assert j_data["ml_and_drift_status"]["available"] is True
        assert j_data["ml_and_drift_status"]["profile"] == "lab"
        assert j_data["ml_and_drift_status"]["ml_mode"] == "robust_ensemble"
