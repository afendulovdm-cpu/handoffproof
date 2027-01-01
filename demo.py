#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2027 Dmitry Afendulov
"""Create synthetic demonstration inputs in a NEW directory; never overwrite."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path


def dump(path, obj):
    raw = (json.dumps(obj, indent=2) + "\n").encode("utf-8")
    with path.open("xb") as file:
        file.write(raw)
    return raw


def stamp(value):
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def build(dst):
    dst.mkdir(parents=False, exist_ok=False)
    out = dst / "output"
    out.mkdir()
    content = b"Synthetic handoff example. This is not a real customer report.\n"
    (out / "report.txt").write_bytes(content)
    now = datetime.now(timezone.utc)
    contract = {
        "schema_version": 1,
        "task_id": "demo-task-01", "run_id": "demo-run-01",
        "expected_role": "reviewer", "issued_at": stamp(now-timedelta(minutes=1)),
        "expires_at": stamp(now+timedelta(days=1)), "artifact_root": "output",
        "criteria": [{"id": "report-present", "description": "A report exists for manual inspection.",
                      "artifact_ids": ["report"]}],
        "artifacts": [{"id": "report", "path": "report.txt"}]
    }
    contract_bytes = dump(dst / "contract.json", contract)
    receipt = {
        "schema_version": 1,
        "task_id": contract["task_id"], "run_id": contract["run_id"],
        "receipt_id": "demo-receipt-01", "role": "reviewer",
        "contract_sha256": hashlib.sha256(contract_bytes).hexdigest(),
        "completed_at": stamp(now), "status": "PASS",
        "criteria": [{"id": "report-present", "status": "PASS", "evidence": ["report"]}],
        "artifacts": [{"id": "report", "path": "report.txt",
                       "sha256": hashlib.sha256(content).hexdigest()}]
    }
    dump(dst / "receipt.json", receipt)
    dump(dst / "history.json", [])
    return dst


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path)
    dst = build(p.parse_args().directory)
    print(f"Created synthetic fixtures in {dst}.")
