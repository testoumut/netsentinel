import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

import pytest

from netsentinel.daemon import NetSentinelDaemon
from netsentinel.flows import FlowTable
from netsentinel.ips import ActiveDefenseIPS, drain_ips_commands, enqueue_ips_command


def test_simultaneous_alert_and_ips_queue_saturation_with_disk_spillover():
    with tempfile.TemporaryDirectory() as tmp:
        cmd_path = os.path.join(tmp, "ips_commands.jsonl")
        state_path = os.path.join(tmp, "blocked.json")
        daemon = NetSentinelDaemon(
            window_sec=10,
            log_path=os.path.join(tmp, "alerts.jsonl"),
            cef_path=os.path.join(tmp, "alerts.cef"),
            db_path=os.path.join(tmp, "state.db"),
            ips_state_path=state_path,
            ips_cmd_path=cmd_path,
            evidence_dir=os.path.join(tmp, "evidence"),
            model_path=os.path.join(tmp, "model.joblib"),
            auto_block=True,
            dry_run_ips=True,
            enable_notifications=False,
            enable_console=False,
            resolve_hostnames=False,
            alert_queue_maxsize=4,
            ips_queue_maxsize=2,
            start_workers=False,
        )
        daemon.ips.max_blocks_per_hour = 200

        release_gate = threading.Event()
        orig_export = daemon.siem.export
        orig_block = daemon.ips.block_ip

        def slow_export(alert):
            release_gate.wait(timeout=3.0)
            return orig_export(alert)

        def slow_block(ip, now=None):
            release_gate.wait(timeout=3.0)
            return orig_block(ip, now=now)

        daemon.siem.export = slow_export
        daemon.ips.block_ip = slow_block
        daemon.start_workers()

        try:
            errors: list[Exception] = []

            def burst(worker_idx: int):
                try:
                    for j in range(10):
                        ip = f"203.0.113.{worker_idx * 10 + j + 1}"
                        # T1021 is non-spoofable so it exercises both alert_queue and ips_queue
                        daemon.emit_alert(
                            ip,
                            "CRITICAL",
                            "T1021",
                            f"Burst alert {worker_idx}-{j}",
                            cooldown_key=f"burst:{ip}",
                            cooldown_sec=30,
                            now_ts=1000.0,
                        )
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=burst, args=(w,)) for w in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)

            assert not errors
            assert daemon.dropped_alerts > 0
            assert daemon.spilled_ips_commands > 0
            assert os.path.exists(cmd_path)

            # Release stalled workers, drain queues and disk spillover
            release_gate.set()
            daemon.alert_queue.join()
            daemon.ips_queue.join()
            daemon.run_tick(now_ts=1020.0)

            assert len(daemon.ips.blocked_ips) == 40
            assert not os.path.exists(f"{cmd_path}.processing")
            with open(state_path, "r", encoding="utf-8") as f:
                saved = json.load(f)
            assert len(saved["blocked_ips"]) == 40
        finally:
            release_gate.set()
            daemon.shutdown(timeout=5.0)


def test_concurrent_enqueue_and_drain_ips_commands_race_and_crash_recovery():
    with tempfile.TemporaryDirectory() as tmp:
        state_file = os.path.join(tmp, "blocked.json")
        cmd_file = os.path.join(tmp, "ips_commands.jsonl")
        ips = ActiveDefenseIPS(enabled=True, max_blocks_per_hour=500, state_path=state_file, dry_run=True)

        total_writers = 6
        per_writer = 15
        writers_done = threading.Event()
        errors: list[Exception] = []

        def writer(w_idx: int):
            try:
                for i in range(per_writer):
                    ip = f"198.51.100.{w_idx * per_writer + i + 1}"
                    enqueue_ips_command("block", ip, cmd_path=cmd_file)
                    time.sleep(0.001)
            except Exception as exc:
                errors.append(exc)

        def drainer():
            try:
                while not writers_done.is_set():
                    drain_ips_commands(ips, cmd_path=cmd_file)
                    time.sleep(0.002)
            except Exception as exc:
                errors.append(exc)

        w_threads = [threading.Thread(target=writer, args=(w,)) for w in range(total_writers)]
        d_threads = [threading.Thread(target=drainer) for _ in range(3)]
        for t in d_threads + w_threads:
            t.start()
        for t in w_threads:
            t.join(timeout=10.0)
        writers_done.set()
        for t in d_threads:
            t.join(timeout=10.0)

        # Final drain after writers finish
        drain_ips_commands(ips, cmd_path=cmd_file)

        assert not errors
        expected_ips = {f"198.51.100.{i + 1}" for i in range(total_writers * per_writer)}
        assert expected_ips.issubset(set(ips.blocked_ips.keys()))
        assert not os.path.exists(f"{cmd_file}.processing")
        leftover_tmps = [f for f in os.listdir(tmp) if f.endswith(".tmp")]
        assert leftover_tmps == []

        # Mid-drain crash recovery while a new command is enqueued concurrently
        enqueue_ips_command("block", "203.0.113.201", cmd_path=cmd_file)
        enqueue_ips_command("block", "203.0.113.202", cmd_path=cmd_file)

        orig_block = ips.block_ip
        fail_once = {"armed": True}

        def crash_on_second(ip, now=None):
            if ip == "203.0.113.202" and fail_once["armed"]:
                fail_once["armed"] = False
                enqueue_ips_command("block", "203.0.113.203", cmd_path=cmd_file)
                raise RuntimeError("simulated crash during drain")
            return orig_block(ip, now=now)

        ips.block_ip = crash_on_second
        with pytest.raises(RuntimeError):
            drain_ips_commands(ips, cmd_path=cmd_file)

        assert os.path.exists(f"{cmd_file}.processing")
        assert os.path.exists(cmd_file)

        # Recovery drain processes BOTH unfinished .processing and newly enqueued cmd_file
        drain_ips_commands(ips, cmd_path=cmd_file)
        assert "203.0.113.201" in ips.blocked_ips
        assert "203.0.113.202" in ips.blocked_ips
        assert "203.0.113.203" in ips.blocked_ips
        assert not os.path.exists(f"{cmd_file}.processing")


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT])
def test_signal_shutdown_drains_workers_without_corruption(sig):
    with tempfile.TemporaryDirectory() as tmp:
        ready_file = os.path.join(tmp, "ready")
        log_path = os.path.join(tmp, "alerts.jsonl")
        cef_path = os.path.join(tmp, "alerts.cef")
        db_path = os.path.join(tmp, "state.db")
        state_path = os.path.join(tmp, "blocked.json")
        cmd_path = os.path.join(tmp, "ips_commands.jsonl")
        evidence_dir = os.path.join(tmp, "evidence")
        model_path = os.path.join(tmp, "model.joblib")

        harness = f"""
import os, signal, time
from netsentinel.daemon import NetSentinelDaemon

daemon = NetSentinelDaemon(
    window_sec=10,
    log_path={log_path!r},
    cef_path={cef_path!r},
    db_path={db_path!r},
    ips_state_path={state_path!r},
    ips_cmd_path={cmd_path!r},
    evidence_dir={evidence_dir!r},
    model_path={model_path!r},
    auto_block=True,
    dry_run_ips=True,
    enable_notifications=False,
    enable_console=False,
    resolve_hostnames=False,
)
daemon.ips.max_blocks_per_hour = 50

def _stop(signum, frame):
    daemon.stop_event.set()

signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)

for i in range(15):
    daemon.db_buffer.append((1000.0 + i, "198.51.100.5", 1000 + i))
    daemon.emit_alert(
        f"203.0.113.{{i + 1}}",
        "HIGH",
        "T1021",
        f"Queued work item {{i}}",
        cooldown_key=f"sig:{{i}}",
        now_ts=1000.0 + i,
    )

with open({ready_file!r}, "w", encoding="utf-8") as f:
    f.write("ready\\n")

try:
    while not daemon.stop_event.is_set():
        time.sleep(0.05)
finally:
    daemon.shutdown(timeout=5.0)
"""
        proc = subprocess.Popen([sys.executable, "-c", harness], cwd=os.getcwd())
        deadline = time.time() + 10.0
        while not os.path.exists(ready_file) and time.time() < deadline:
            assert proc.poll() is None
            time.sleep(0.05)
        assert os.path.exists(ready_file)

        os.kill(proc.pid, sig)
        rc = proc.wait(timeout=8.0)
        assert rc == 0

        # Verify no leaked temp/processing files
        leftovers = [f for f in os.listdir(tmp) if f.endswith(".tmp") or f.endswith(".processing")]
        assert leftovers == []

        # Verify alerts.jsonl is valid JSONL and drained all 15 alerts
        with open(log_path, "r", encoding="utf-8") as f:
            lines = [json.loads(line) for line in f if line.strip()]
        assert len(lines) == 15

        # Verify blocked_ips.json is valid JSON and drained all 15 blocks
        with open(state_path, "r", encoding="utf-8") as f:
            blocked = json.load(f)
        assert len(blocked["blocked_ips"]) == 15

        # Verify SQLite db_buffer was flushed cleanly on shutdown
        conn = sqlite3.connect(db_path)
        try:
            count = conn.execute("SELECT COUNT(*) FROM port_events").fetchone()[0]
            assert count == 15
        finally:
            conn.close()


def test_high_volume_flow_table_churn_and_idle_ttl():
    ft = FlowTable(
        max_flows=200,
        exfil_bytes_threshold=5000,
        exfil_ratio_threshold=5.0,
        idle_timeout_sec=10.0,
    )
    hot_src, hot_dst = "10.0.0.2", "198.51.100.2"
    ft.update(hot_src, hot_dst, 50000, 443, "TCP", 500, 1000.0)

    for i in range(15_000):
        ts = 1000.0 + (i * 0.005)
        # Keep hot flow active every 50 packets to verify LRU retention
        if i % 50 == 0:
            ft.update(hot_src, hot_dst, 50000, 443, "TCP", 10, ts)
        src = f"10.{(i >> 8) & 255}.{i & 255}.1"
        dst = f"198.51.{(i >> 8) & 255}.{(i % 250) + 1}"
        ft.update(src, dst, 30000 + (i % 1000), 443, "TCP", 120, ts)
        assert len(ft.flows) <= 200

    # Hot flow remained in table despite 15,000 flow churn
    hot_key = ft._canonical_key(hot_src, hot_dst, 50000, 443, "TCP")
    assert hot_key in ft.flows
    assert ft.flows[hot_key].bytes_out >= 3000

    # Idle TTL resets flow after >10s of inactivity
    last_hot_ts = ft.flows[hot_key].last_ts
    rec_after_ttl, alerts_after_ttl = ft.update(hot_src, hot_dst, 50000, 443, "TCP", 300, last_hot_ts + 25.0)
    assert rec_after_ttl.bytes_out == 300
    assert not alerts_after_ttl

    # Outbound exfiltration still fires accurately after reset
    _, exfil_alerts = ft.update(hot_src, hot_dst, 50000, 443, "TCP", 6000, last_hot_ts + 25.5)
    assert len(exfil_alerts) == 1 and exfil_alerts[0][1] == "T1567"
