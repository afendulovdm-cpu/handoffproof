#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2027 Dmitry Afendulov
"""Offline verification of a contract, evidence receipt and local artefacts."""
import argparse
import datetime as dt
import hashlib
import json
import ntpath
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import sys

VERSION = "0.1.1"
MAX_JSON = 1024 * 1024
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
SHA_RE = re.compile(r"[0-9a-f]{64}\Z")
STAMP_RE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z\Z")


class Rejected(Exception):
    def __init__(self, code, message, invalid=False):
        super().__init__(message)
        self.code = code
        self.invalid = invalid


def bad(code, message):
    raise Rejected(code, message, invalid=True)


def fail(code, message):
    raise Rejected(code, message)


def unique_pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            bad("duplicate_json_key", f"Duplicate JSON key: {key!r}")
        result[key] = value
    return result


def nonfinite(value):
    bad("nonfinite_json", f"Non-finite JSON value: {value}")


def load_json(path, name):
    try:
        # Metadata paths are supplied by the verifier, not by either manifest.
        # Reject final symlinks/special files before bounded reads.
        before = path.lstat()
        reject_link(before, name)
        if not stat.S_ISREG(before.st_mode):
            bad("wrong_file_type", f"{name} must be a regular JSON file")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if not stat.S_ISREG(opened.st_mode):
                bad("wrong_file_type", f"{name} must be a regular JSON file")
            raw = stream.read(MAX_JSON + 1)
        if len(raw) > MAX_JSON:
            bad("json_too_large", f"{name} exceeds {MAX_JSON} bytes")
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs,
                          parse_constant=nonfinite)
        return data, raw
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        bad("invalid_json", f"Cannot read {name}: {type(exc).__name__}: {exc}")


def fields(obj, required, optional=(), *, name):
    if not isinstance(obj, dict):
        bad("invalid_schema", f"{name} must be an object")
    missing, extra = set(required) - obj.keys(), obj.keys() - set(required) - set(optional)
    if missing or extra:
        bad("invalid_schema", f"{name}: missing={sorted(missing)}, unknown={sorted(extra)}")


def ident(value, label):
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        bad("invalid_id", f"{label} must be a nonempty ASCII ID (letters, digits, dot, underscore, hyphen)")
    return value


def digest(value, label):
    if not isinstance(value, str) or not SHA_RE.fullmatch(value):
        bad("invalid_digest", f"{label} must be 64 lowercase hexadecimal characters")
    return value


def timestamp(value, label):
    if not isinstance(value, str) or not STAMP_RE.fullmatch(value):
        bad("invalid_timestamp", f"{label} must be a UTC timestamp ending Z")
    try:
        return dt.datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        bad("invalid_timestamp", f"{label} is not a valid date and time")


def list_of_ids(value, label):
    if not isinstance(value, list) or not value:
        bad("missing_evidence", f"{label} must be a nonempty list")
    result = [ident(a, label) for a in value]
    if len(set(result)) != len(result):
        bad("duplicate_id", f"{label} contains duplicate IDs")
    return set(result)


def indexed(records, key, label):
    if not isinstance(records, list) or not records:
        bad("invalid_schema", f"{label} must be a nonempty array")
    result = {}
    for rec in records:
        if not isinstance(rec, dict):
            bad("invalid_schema", f"{label} contains a non-object")
        value = ident(rec.get(key), f"{label}.{key}")
        if value in result:
            bad("duplicate_id", f"{label} has duplicate ID {value!r}")
        result[value] = rec
    return result


def reserved_windows_component(component):
    # Apply Windows rules on every host. ntpath.isreserved was introduced in
    # Python 3.13; older runtimes use a conservative DOS-device-name check.
    # The input is a single component, already checked for unsafe punctuation,
    # trailing dots/spaces, controls and separators by path_parts.
    native = getattr(ntpath, "isreserved", None)
    if native is not None and native(component):
        return True
    # Device names remain reserved before an extension, including a space
    # before the dot and the Windows-recognized superscript digits 1, 2, 3.
    stem = component.split(".", 1)[0].rstrip(" ").upper()
    return (stem in {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
            or (len(stem) == 4 and stem[:3] in {"COM", "LPT"}
                and stem[3] in "123456789¹²³"))


def path_parts(value, label, allow_dot=False):
    if allow_dot and value == ".":
        return ()
    if (not isinstance(value, str) or not value or len(value) > 1024
            or "\\" in value or ":" in value or "\x00" in value or value.startswith("/")
            or PureWindowsPath(value).is_absolute()):
        bad("unsafe_path", f"{label} must be a relative forward-slash path")
    chunks = value.split("/")
    for c in chunks:
        # Reject traversal, ambiguous NTFS names and control characters consistently.
        if (c in ("", ".", "..") or c[-1:] in (" ", ".")
                or any(ord(x) < 32 or ord(x) == 127 or 0xD800 <= ord(x) <= 0xDFFF
                       or x in '<>"|?*' for x in c)
                or reserved_windows_component(c)):
            bad("unsafe_path", f"{label} contains an unsafe path component")
    return tuple(chunks)


def reject_link(st, name):
    if stat.S_ISLNK(st.st_mode) or (
            getattr(st, "st_file_attributes", 0)
            & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)):
        fail("symlink", f"{name}: symlink or reparse point is not allowed")


def checked_path(base, parts, directory, label):
    """Check all components with lstat; caller controls root and avoids concurrent mutation."""
    p = base
    for i, part in enumerate(parts):
        p = p / part
        try:
            st = p.lstat()
        except OSError as exc:
            fail("missing_path", f"{label}: missing/inaccessible path component ({exc.__class__.__name__})")
        reject_link(st, label)
        need_dir = directory or i < len(parts) - 1
        if need_dir and not stat.S_ISDIR(st.st_mode):
            fail("wrong_file_type", f"{label}: expected directory")
        if not need_dir and not stat.S_ISREG(st.st_mode):
            fail("wrong_file_type", f"{label}: expected regular file")
    return p


def checked_root(root):
    # The verifier chooses this boundary; reject a symlink at the boundary itself.
    # Canonicalize trusted ancestors (e.g. macOS /var -> /private/var).
    # All untrusted components beneath that resolved root are checked separately.
    if ".." in root.parts or root.anchor.startswith(("\\\\", "//")):
        bad("unsafe_path", "root path may not contain parent traversal or a UNC share")
    try:
        info = root.lstat()
        reject_link(info, "validation root")
        if not stat.S_ISDIR(info.st_mode):
            fail("wrong_file_type", "validation root must be a directory")
        return root.resolve(strict=True)
    except OSError as exc:
        fail("missing_path", f"validation root unavailable ({exc.__class__.__name__})")
    except RuntimeError:
        fail("unsafe_path", "validation root cannot be resolved")


def sha_file(file, label):
    # O_NOFOLLOW is additional defense of final component on supporting systems.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(file, flags)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            reject_link(before, label)
            if not stat.S_ISREG(before.st_mode):
                fail("wrong_file_type", f"{label}: expected a regular file")
            h = hashlib.sha256()
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                h.update(chunk)
            after = os.fstat(stream.fileno())
            if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                fail("file_changed", f"{label}: file changed while hashing")
        final = file.lstat()
        reject_link(final, label)
        if not stat.S_ISREG(final.st_mode) or (
                final.st_dev, final.st_ino, final.st_size, final.st_mtime_ns) != (
                    before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns):
            fail("file_changed", f"{label}: file identity or metadata changed while hashing")
        return h.hexdigest()
    except OSError as exc:
        fail("file_error", f"{label}: could not hash a regular file ({exc.__class__.__name__})")


def utc_now():
    return dt.datetime.now(dt.timezone.utc)


def validate(contract, raw, receipt, root, history=None, now=None):
    # The explicit now override remains a fixed clock for direct test callers.
    # The CLI always samples the live clock both before and after file I/O.
    clock = utc_now if now is None else lambda: now
    fields(contract, ("schema_version", "task_id", "run_id", "expected_role",
                      "issued_at", "expires_at", "artifact_root", "criteria", "artifacts"),
           name="contract")
    fields(receipt, ("schema_version", "task_id", "run_id", "receipt_id", "role",
                     "contract_sha256", "completed_at", "status", "criteria", "artifacts"),
           name="receipt")
    for x, name in ((contract, "contract"), (receipt, "receipt")):
        if type(x["schema_version"]) is not int or x["schema_version"] != 1:
            bad("invalid_schema", f"{name}.schema_version must equal integer 1")
        for key in ("task_id", "run_id"):
            ident(x[key], f"{name}.{key}")
    ident(contract["expected_role"], "contract.expected_role")
    ident(receipt["role"], "receipt.role")
    ident(receipt["receipt_id"], "receipt.receipt_id")
    for key in ("task_id", "run_id"):
        if contract[key] != receipt[key]:
            fail("identity_mismatch", f"{key} does not match the independent contract")
    if contract["expected_role"] != receipt["role"]:
        fail("role_mismatch", "receipt.role does not match contract.expected_role")
    if digest(receipt["contract_sha256"], "receipt.contract_sha256") != hashlib.sha256(raw).hexdigest():
        fail("contract_mismatch", "receipt is not bound to the exact contract bytes")
    start = timestamp(contract["issued_at"], "contract.issued_at")
    expiry = timestamp(contract["expires_at"], "contract.expires_at")
    completed = timestamp(receipt["completed_at"], "receipt.completed_at")
    checked_at = clock()
    if expiry <= start:
        bad("invalid_time_window", "contract.expires_at must be later than issued_at")
    if not start <= completed <= expiry or checked_at > expiry or completed > checked_at:
        fail("stale_receipt", "receipt is outside the contract validity window or completed in the future")
    if not isinstance(receipt["status"], str):
        bad("invalid_schema", "receipt.status must be a string")
    if receipt["status"] != "PASS":
        fail("not_pass", "receipt status is not PASS")
    if history is not None:
        if not isinstance(history, list):
            bad("invalid_history", "history must be an array of prior accepted receipt identities")
        seen_receipt, seen_run = set(), set()
        for item in history:
            fields(item, ("task_id", "run_id", "receipt_id"), name="history entry")
            for key in ("task_id", "run_id", "receipt_id"):
                ident(item[key], f"history.{key}")
            if item["receipt_id"] in seen_receipt or item["run_id"] in seen_run:
                bad("invalid_history", "history repeats an accepted receipt_id or run_id")
            seen_receipt.add(item["receipt_id"])
            seen_run.add(item["run_id"])
        if receipt["receipt_id"] in seen_receipt or receipt["run_id"] in seen_run:
            fail("duplicate_receipt", "receipt_id or globally unique run_id already listed in history")
    a_expected = indexed(contract["artifacts"], "id", "contract.artifacts")
    a_reported = indexed(receipt["artifacts"], "id", "receipt.artifacts")
    c_expected = indexed(contract["criteria"], "id", "contract.criteria")
    c_reported = indexed(receipt["criteria"], "id", "receipt.criteria")
    if a_expected.keys() != a_reported.keys():
        fail("artifact_set_mismatch", "artifact IDs in the receipt must exactly match contract")
    if c_expected.keys() != c_reported.keys():
        fail("criteria_set_mismatch", "criterion IDs in the receipt must exactly match contract")
    root_parts = path_parts(contract["artifact_root"], "contract.artifact_root", allow_dot=True)
    artifact_parts = {}
    seen_paths = set()
    for aid, entry in a_expected.items():
        fields(entry, ("id", "path"), ("sha256",), name=f"contract artifact {aid}")
        artifact_parts[aid] = path_parts(entry["path"], f"contract artifact {aid}.path")
        # No two IDs point at the same path, even on case-insensitive filesystems.
        normalized = tuple(x.casefold() for x in artifact_parts[aid])
        if normalized in seen_paths:
            bad("duplicate_artifact_path", f"contract artifact {aid} repeats an artifact path")
        seen_paths.add(normalized)
        if "sha256" in entry:
            digest(entry["sha256"], f"contract artifact {aid}.sha256")
        observed = a_reported[aid]
        fields(observed, ("id", "path", "sha256"), name=f"receipt artifact {aid}")
        path_parts(observed["path"], f"receipt artifact {aid}.path")
        digest(observed["sha256"], f"receipt artifact {aid}.sha256")
        if entry["path"] != observed["path"]:
            fail("artifact_path_mismatch", f"artifact {aid}: path does not match contract")
    for cid, expected in c_expected.items():
        fields(expected, ("id", "description", "artifact_ids"), name=f"contract criterion {cid}")
        if not isinstance(expected["description"], str) or not expected["description"].strip():
            bad("invalid_schema", f"criterion {cid}: description is required")
        required = list_of_ids(expected["artifact_ids"], f"criterion {cid}.artifact_ids")
        if not required <= a_expected.keys():
            bad("unknown_evidence", f"criterion {cid} requires an unknown artifact")
        measured = c_reported[cid]
        fields(measured, ("id", "status", "evidence"), name=f"receipt criterion {cid}")
        if not isinstance(measured["status"], str):
            bad("invalid_schema", f"criterion {cid}: status must be a string")
        if measured["status"] != "PASS":
            fail("criterion_not_pass", f"criterion {cid}: status is not PASS")
        provided = list_of_ids(measured["evidence"], f"criterion {cid}.evidence")
        if provided != required:
            fail("evidence_mismatch", f"criterion {cid}: evidence must exactly match required artifact IDs")
    root = checked_root(root)
    base = checked_path(root, root_parts, True, "artifact_root")
    verified = []
    for aid, parts in artifact_parts.items():
        item = a_expected[aid]
        name = f"artifact {aid}"
        file = checked_path(base, parts, False, name)
        actual = sha_file(file, name)
        if a_reported[aid]["sha256"] != actual or ("sha256" in item and item["sha256"] != actual):
            fail("hash_mismatch", f"{name}: SHA-256 mismatch")
        verified.append({"id": aid, "path": item["path"], "sha256": actual})
    # Hashing can take longer than the remaining validity window.
    checked_at = clock()
    if checked_at > expiry or completed > checked_at:
        fail("stale_receipt", "receipt expired or is in the future at the final clock check")
    return {
        "status": "PASS", "task_id": contract["task_id"], "run_id": contract["run_id"],
        "receipt_id": receipt["receipt_id"], "role": receipt["role"],
        "verified_criteria": len(c_expected), "verified_artifacts": verified,
        "history_checked": history is not None,
        "scope": "Structural and file-integrity checks only; semantic correctness and identity not verified."
    }


def print_text(message):
    # Preserve ordinary Unicode terminals, but never fail solely because a
    # diagnostic or status contains characters unavailable in stdout's codec.
    try:
        print(message)
    except UnicodeEncodeError:
        encoding = sys.stdout.encoding or "ascii"
        print(message.encode(encoding, errors="backslashreplace").decode(encoding))


def emit(report, json_output):
    if json_output:
        print(json.dumps(report, ensure_ascii=True, indent=2))
    elif report["status"] == "PASS":
        print_text(f"PASS: {report['task_id']} / {report['run_id']} - "
              f"{report['verified_criteria']} criterion claims linked to "
              f"{len(report['verified_artifacts'])} hash-verified artifact(s).")
        print("History checked." if report["history_checked"] else "History not supplied; replay not checked.")
        print(report["scope"])
    else:
        print_text(f"{report['status']} [{report['code']}]: {report['message']}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="command", required=True)
    verify = sub.add_parser("verify", help="Check a separately authored contract and receipt")
    verify.add_argument("--contract", type=Path, required=True)
    verify.add_argument("--receipt", type=Path, required=True)
    verify.add_argument("--root", type=Path, required=True)
    verify.add_argument("--history", type=Path)
    verify.add_argument("--json", action="store_true", dest="json_output")
    args = ap.parse_args(argv)
    try:
        contract, raw = load_json(args.contract, "contract")
        receipt, _ = load_json(args.receipt, "receipt")
        history = load_json(args.history, "history")[0] if args.history is not None else None
        # Reject explicitly supplied JSON null, rather than silently treating it as absent.
        if args.history is not None and history is None:
            bad("invalid_history", "history cannot be null")
        report = validate(contract, raw, receipt, args.root, history)
        emit(report, args.json_output)
        return 0
    except Rejected as exc:
        emit({"status": "INVALID" if exc.invalid else "FAIL",
              "code": exc.code, "message": str(exc)}, args.json_output)
        return 2 if exc.invalid else 1


if __name__ == "__main__":
    sys.exit(main())
