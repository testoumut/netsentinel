import os
import subprocess
import sys
import tempfile

import numpy as np
import pandas as pd

from benchmarks.run_benchmark import (
    CIC_CORE_FEATURES,
    load_real_dataset,
    run_benchmark,
    run_cross_day_benchmark,
)


def _make_cic_csv(path: str, n_rows: int, seed: int, include_timestamp: bool = True, single_block: bool = False) -> None:
    rng = np.random.default_rng(seed)
    rows = []
    for i in range(n_rows):
        if single_block:
            is_attack = i >= int(n_rows * 0.80)
        else:
            is_attack = (i % 4 == 0)
        row = {col: float(rng.uniform(50, 200) if is_attack else rng.uniform(1, 20)) for col in CIC_CORE_FEATURES}
        row["Extra Feature"] = float(rng.normal(0, 1))
        row["Label"] = "PortScan" if is_attack else "BENIGN"
        if include_timestamp:
            # Deliberately shuffle timestamps to verify chronological sorting
            row["Timestamp"] = f"2026-12-01 00:{(n_rows - i) // 60:02d}:{(n_rows - i) % 60:02d}"
        rows.append(row)
    pd.DataFrame(rows).to_csv(path, index=False)


def test_benchmark_timestamp_sorting_and_stratified_fallback():
    with tempfile.TemporaryDirectory() as tmp:
        ts_csv = os.path.join(tmp, "with_ts.csv")
        _make_cic_csv(ts_csv, n_rows=120, seed=1, include_timestamp=True, single_block=False)
        X_df, y, _, meta = load_real_dataset(ts_csv, max_rows=500)
        assert meta["timestamp_sorted"] is True
        res = run_benchmark(X_df, y, "test-ts", report_path=os.path.join(tmp, "eval_ts.md"), meta=meta)
        assert res["timestamp_sorted"] is True
        assert res["used_stratified_fallback"] is False
        assert len(res["results"]) == 4

        # Single-block dataset (first 80% benign, last 20% attack) forces stratified fallback
        fb_csv = os.path.join(tmp, "fallback.csv")
        _make_cic_csv(fb_csv, n_rows=120, seed=2, include_timestamp=False, single_block=True)
        X_fb, y_fb, _, meta_fb = load_real_dataset(fb_csv, max_rows=500)
        assert meta_fb["timestamp_sorted"] is False
        res_fb = run_benchmark(X_fb, y_fb, "test-fb", report_path=os.path.join(tmp, "eval_fb.md"), meta=meta_fb)
        assert res_fb["used_stratified_fallback"] is True


def test_benchmark_cross_day_train_and_test_csv_cli():
    with tempfile.TemporaryDirectory() as tmp:
        train_csv = os.path.join(tmp, "day1_train.csv")
        test_csv = os.path.join(tmp, "day2_test.csv")
        out_md = os.path.join(tmp, "cross_eval.md")
        _make_cic_csv(train_csv, n_rows=120, seed=10, include_timestamp=True, single_block=False)
        _make_cic_csv(test_csv, n_rows=100, seed=20, include_timestamp=True, single_block=False)

        summary = run_cross_day_benchmark(train_csv, test_csv, max_rows=500, report_path=out_md)
        assert summary["mode"] == "cross_day"
        assert len(summary["results"]) == 4
        assert os.path.exists(out_md)
        content = open(out_md, "r", encoding="utf-8").read()
        assert "Cross-Capture" in content
        assert "Zero same-file train/test leakage" in content

        # CLI argument validation: providing only --train-csv must exit non-zero
        bad = subprocess.run(
            [sys.executable, "benchmarks/run_benchmark.py", "--train-csv", train_csv],
            capture_output=True,
            text=True,
            check=False,
        )
        assert bad.returncode != 0
