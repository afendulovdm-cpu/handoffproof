# SPDX-License-Identifier: MIT
# Copyright (c) 2027 Dmitry Afendulov
"""Integration tests: exercise the actual CLI in a subprocess (no network)."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import handoffproof

from demo import build, stamp

CLI = Path(__file__).with_name("handoffproof.py").absolute()


class CliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.root = build(self.base / "case")
        self.contract_path = self.root / "contract.json"
        self.receipt_path = self.root / "receipt.json"
        self.history_path = self.root / "history.json"
        self.contract = json.loads(self.contract_path.read_text())
        self.receipt = json.loads(self.receipt_path.read_text())

    def tearDown(self):
        self.temp.cleanup()

    def save(self, rebind=True):
        self.contract_path.write_text(json.dumps(self.contract), encoding="utf-8")
        if rebind:
            self.receipt["contract_sha256"] = hashlib.sha256(self.contract_path.read_bytes()).hexdigest()
        self.receipt_path.write_text(json.dumps(self.receipt), encoding="utf-8")

    def verify(self, code, error=None, use_history=True, root=None, json_output=True, env=None):
        argv = [sys.executable, str(CLI), "verify", "--contract", str(self.contract_path),
                "--receipt", str(self.receipt_path), "--root", str(root or self.root)]
        if use_history:
            argv += ["--history", str(self.history_path)]
        if json_output:
            argv.append("--json")
        res = subprocess.run(argv, capture_output=True, text=True, timeout=10, env=env)
        self.assertEqual(res.returncode, code, f"stdout={res.stdout}; stderr={res.stderr}")
        self.assertEqual(res.stderr, "")
        if json_output:
            out = json.loads(res.stdout)
            self.assertEqual(out["status"], {0: "PASS", 1: "FAIL", 2: "INVALID"}[code])
            if error is not None:
                self.assertEqual(out["code"], error, out)
            return out
        return res.stdout

    def link(self, target, link, is_dir=False):
        try:
            link.symlink_to(target, target_is_directory=is_dir)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"Symlink creation unavailable: {exc}")

    def test_pass_json(self):
        out = self.verify(0)
        self.assertTrue(out["history_checked"])
        self.assertEqual(out["verified_criteria"], 1)
        self.assertEqual(out["verified_artifacts"][0]["id"], "report")

    def test_pass_text_without_history(self):
        out = self.verify(0, use_history=False, json_output=False)
        self.assertIn("PASS", out)
        self.assertIn("replay not checked", out)

    def test_pass_contract_known_hash(self):
        self.contract["artifacts"][0]["sha256"] = self.receipt["artifacts"][0]["sha256"]
        self.save()
        self.verify(0)

    def test_task_mismatch(self):
        self.receipt["task_id"] = "different-task"
        self.save()
        self.verify(1, "identity_mismatch")

    def test_run_mismatch(self):
        self.receipt["run_id"] = "different-run"
        self.save()
        self.verify(1, "identity_mismatch")

    def test_wrong_role(self):
        self.receipt["role"] = "writer"
        self.save()
        self.verify(1, "role_mismatch")

    def test_contract_bytes_changed_same_ids(self):
        self.contract["criteria"][0]["description"] = "New criterion semantics"
        self.save(rebind=False)
        self.verify(1, "contract_mismatch")

    def test_stale_expiry(self):
        now = datetime.now(timezone.utc)
        self.contract["issued_at"] = stamp(now-timedelta(days=2))
        self.contract["expires_at"] = stamp(now-timedelta(days=1))
        self.receipt["completed_at"] = stamp(now-timedelta(hours=36))
        self.save()
        self.verify(1, "stale_receipt")

    def test_completed_before_issued(self):
        self.receipt["completed_at"] = "2000-01-01T00:00:00Z"
        self.save()
        self.verify(1, "stale_receipt")

    def test_future_completion(self):
        self.receipt["completed_at"] = stamp(datetime.now(timezone.utc)+timedelta(hours=1))
        self.save()
        self.verify(1, "stale_receipt")

    def test_invalid_time_window(self):
        self.contract["expires_at"] = self.contract["issued_at"]
        self.save()
        self.verify(2, "invalid_time_window")

    def test_overall_not_pass(self):
        self.receipt["status"] = "FAIL"
        self.save()
        self.verify(1, "not_pass")

    def test_overall_pass_criterion_fail(self):
        self.receipt["criteria"][0]["status"] = "FAIL"
        self.save()
        self.verify(1, "criterion_not_pass")

    def test_missing_evidence(self):
        self.receipt["criteria"][0]["evidence"] = []
        self.save()
        self.verify(2, "missing_evidence")

    def test_wrong_evidence(self):
        self.receipt["criteria"][0]["evidence"] = ["other"]
        self.save()
        self.verify(1, "evidence_mismatch")

    def test_duplicate_evidence(self):
        self.receipt["criteria"][0]["evidence"] = ["report", "report"]
        self.save()
        self.verify(2, "duplicate_id")

    def test_missing_criterion(self):
        self.contract["criteria"].append({"id": "second", "description": "Second check", "artifact_ids": ["report"]})
        self.save()
        self.verify(1, "criteria_set_mismatch")

    def test_missing_artifact_receipt(self):
        self.contract["artifacts"].append({"id": "second", "path": "another.txt"})
        self.save()
        self.verify(1, "artifact_set_mismatch")

    def test_missing_file(self):
        (self.root / "output/report.txt").unlink()
        self.verify(1, "missing_path")

    def test_changed_file(self):
        (self.root / "output/report.txt").write_text("changed")
        self.verify(1, "hash_mismatch")

    def test_incorrect_expected_digest(self):
        self.contract["artifacts"][0]["sha256"] = "0"*64
        self.save()
        self.verify(1, "hash_mismatch")

    def test_receipt_path_override(self):
        self.receipt["artifacts"][0]["path"] = "other.txt"
        self.save()
        self.verify(1, "artifact_path_mismatch")

    def test_traversal_artifact(self):
        self.contract["artifacts"][0]["path"] = "../receipt.json"
        self.receipt["artifacts"][0]["path"] = "../receipt.json"
        self.save()
        self.verify(2, "unsafe_path")

    def test_traversal_root(self):
        self.contract["artifact_root"] = "../"
        self.save()
        self.verify(2, "unsafe_path")

    def test_absolute_path(self):
        self.contract["artifacts"][0]["path"] = "/synthetic-outside/report.txt"
        self.save()
        self.verify(2, "unsafe_path")

    def test_windows_drive_path(self):
        self.contract["artifacts"][0]["path"] = "C:/Windows/hello.txt"
        self.save()
        self.verify(2, "unsafe_path")

    def test_windows_backslash(self):
        self.contract["artifacts"][0]["path"] = r"..\secret.txt"
        self.save()
        self.verify(2, "unsafe_path")

    def test_duplicate_ids(self):
        self.contract["artifacts"].append(self.contract["artifacts"][0].copy())
        self.save()
        self.verify(2, "duplicate_id")

    def test_duplicate_path_alias(self):
        self.contract["artifacts"].append({"id": "copy", "path": "REPORT.TXT"})
        self.receipt["artifacts"].append({"id": "copy", "path": "REPORT.TXT", "sha256": "0"*64})
        self.save()
        self.verify(2, "duplicate_artifact_path")

    def test_symlink_file_inside_root(self):
        file = self.root / "output/report.txt"
        same = self.root / "output/same.txt"
        file.rename(same)
        self.link(same, file)
        self.verify(1, "symlink")

    def test_symlink_directory_outside_root(self):
        output = self.root / "output"
        elsewhere = self.base / "elsewhere"
        output.rename(elsewhere)
        self.link(elsewhere, output, True)
        self.verify(1, "symlink")

    def test_symlink_validation_root(self):
        alias = self.base / "alias"
        self.link(self.root, alias, True)
        self.verify(1, "symlink", root=alias)

    def test_directory_artifact(self):
        file = self.root / "output/report.txt"
        file.unlink()
        file.mkdir()
        self.verify(1, "wrong_file_type")

    def test_duplicate_receipt_history(self):
        self.history_path.write_text(json.dumps([{"task_id": "different", "run_id": "other-run",
                                                   "receipt_id": self.receipt["receipt_id"]}]))
        self.verify(1, "duplicate_receipt")

    def test_duplicate_run_history(self):
        self.history_path.write_text(json.dumps([{"task_id": "other", "run_id": self.receipt["run_id"],
                                                   "receipt_id": "other-receipt"}]))
        self.verify(1, "duplicate_receipt")

    def test_invalid_history(self):
        self.history_path.write_text("null")
        self.verify(2, "invalid_history")

    def test_history_unrelated(self):
        self.history_path.write_text(json.dumps([{"task_id": "other", "run_id": "other-run",
                                                  "receipt_id": "other-receipt"}]))
        self.verify(0)

    def test_invalid_json(self):
        self.receipt_path.write_text("{ broken")
        self.verify(2, "invalid_json")

    def test_duplicate_json_key(self):
        self.receipt_path.write_text('{"status":"PASS","status":"FAIL"}')
        self.verify(2, "duplicate_json_key")

    def test_nonfinite_json(self):
        self.receipt_path.write_text('{"status":NaN}')
        self.verify(2, "nonfinite_json")

    def test_dot_artifact_root(self):
        self.contract["artifact_root"] = "."
        self.contract["artifacts"][0]["path"] = "output/report.txt"
        self.receipt["artifacts"][0]["path"] = "output/report.txt"
        self.save()
        self.verify(0)

    def test_invalid_digest(self):
        self.receipt["artifacts"][0]["sha256"] = "not-a-sha"
        self.save()
        self.verify(2, "invalid_digest")

    def test_no_evidence_contract(self):
        self.contract["artifacts"] = []
        self.receipt["artifacts"] = []
        self.save()
        self.verify(2, "invalid_schema")

    def test_metadata_symlink(self):
        moved = self.root / "receipt-real.json"
        self.receipt_path.rename(moved)
        self.link(moved, self.receipt_path)
        self.verify(1, "symlink")

    def test_invalid_unicode_path(self):
        self.contract["artifacts"][0]["path"] = "invalid-\ud800.txt"
        self.receipt["artifacts"][0]["path"] = "invalid-\ud800.txt"
        self.save()
        self.verify(2, "unsafe_path")

    def test_expiry_during_hashing(self):
        # No sleeps or large files: sample a deterministic clock before and
        # after actual artifact hashing. The final time is beyond expiry.
        start = handoffproof.timestamp(self.receipt["completed_at"], "completed")
        end = handoffproof.timestamp(self.contract["expires_at"], "expires")
        with patch.object(handoffproof, "utc_now", side_effect=[start, end+timedelta(microseconds=1)]) as clock:
            with self.assertRaises(handoffproof.Rejected) as exc:
                handoffproof.validate(self.contract, self.contract_path.read_bytes(),
                                      self.receipt, self.root, [])
        self.assertEqual(exc.exception.code, "stale_receipt")
        self.assertFalse(exc.exception.invalid)
        self.assertEqual(clock.call_count, 2)

    def test_final_clock_exact_expiry_passes(self):
        start = handoffproof.timestamp(self.receipt["completed_at"], "completed")
        end = handoffproof.timestamp(self.contract["expires_at"], "expires")
        with patch.object(handoffproof, "utc_now", side_effect=[start, end]):
            report = handoffproof.validate(self.contract, self.contract_path.read_bytes(),
                                           self.receipt, self.root, [])
        self.assertEqual(report["status"], "PASS")

    def test_ascii_text_pass(self):
        self.assertIn("PASS", self.verify(0, json_output=False,
            env=dict(os.environ, PYTHONIOENCODING="ascii")))

    def test_ascii_text_diagnostic(self):
        self.receipt["unknown_é"] = 1
        self.save()
        out = self.verify(2, json_output=False, env=dict(os.environ, PYTHONIOENCODING="ascii"))
        self.assertIn("INVALID [invalid_schema]", out)
        self.assertIn("unknown_", out)

    def test_invalid_receipt_status_type(self):
        self.receipt["status"] = []
        self.save()
        self.verify(2, "invalid_schema")

    def test_invalid_criterion_status_type(self):
        self.receipt["criteria"][0]["status"] = None
        self.save()
        self.verify(2, "invalid_schema")

    def test_invalid_history_precedes_matching_identity(self):
        entry = {k: self.receipt[k] for k in ("task_id", "run_id", "receipt_id")}
        self.history_path.write_text(json.dumps([entry, entry]))
        self.verify(2, "invalid_history")

    def test_reserved_windows_device_names(self):
        names = ("CON", "prn.txt", "aux.data", "NUL .txt", "CONIN$", "conout$.log",
                 "COM1", "com9.log", "LPT1.txt", "lpt9", "COM¹.txt", "lpt²", "LPT³.log")
        for name in names:
            with self.subTest(name=name):
                self.contract["artifacts"][0]["path"] = "nested/" + name
                self.receipt["artifacts"][0]["path"] = "nested/" + name
                self.save()
                self.verify(2, "unsafe_path", env=dict(os.environ, PYTHONWARNINGS="error"))

    def test_reserved_windows_artifact_root(self):
        self.contract["artifact_root"] = "nested/NUL.txt"
        self.save()
        self.verify(2, "unsafe_path")

    def test_windows_reserved_fallback_and_valid_names(self):
        # Exercise fallback explicitly even on 3.13+ and preserve the original
        # spelling/identity of ordinary filenames (no normalization).
        reserved = ("CON", "nul .txt", "COM¹", "lpt².txt", "COM³", "conin$.x")
        good = ("COM10", "LPT0", "CONSOLE.txt", "NULled", "report-².txt", "COM.report")
        for native in (getattr(handoffproof.ntpath, "isreserved", None), None):
            with patch.object(handoffproof.ntpath, "isreserved", native, create=True):
                for name in reserved:
                    with self.subTest(name=name, native=bool(native)):
                        with self.assertRaises(handoffproof.Rejected) as exc:
                            handoffproof.path_parts(name, "path")
                        self.assertEqual(exc.exception.code, "unsafe_path")
                for name in good:
                    with self.subTest(name=name, native=bool(native)):
                        self.assertEqual(handoffproof.path_parts(name, "path"), (name,))

    def test_cli_no_deprecation_warning(self):
        self.verify(0, env=dict(os.environ, PYTHONWARNINGS="error"))

    def test_unknown_schema_field(self):
        self.receipt["other"] = 1
        self.save()
        self.verify(2, "invalid_schema")


if __name__ == "__main__":
    unittest.main(verbosity=2)
