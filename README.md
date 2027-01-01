# HandoffProof (working name)

An offline, framework-independent verification CLI for **file-backed agent handoffs**. A controller defines the expected task first. A worker returns a receipt. A separate verifier checks the receipt and actual files before accepting a handoff.

**Experimental MVP, version 0.1.1.** No claim of name uniqueness or production-readiness. Released under the MIT license; see LICENSE.

## Why this exists

A workflow can emit a plausible "done" message even if the run ID is wrong, the expected reviewer role is missing, a required artifact is absent, or the payload is stale. A tool-authorization guard controls **what a worker may do**. HandoffProof checks a narrower **postcondition**: did this receipt match the independently supplied contract and did the referenced local files actually have the claimed bytes? Use it after tool-authorization checks, not in place of them.

For example, an orchestrator requests a report and a trace under a dedicated output directory. It can stop the next stage when the receipt describes another task, omits the trace, references an unapproved path, claims PASS without required file evidence, or refers to different bytes. A human or an independent evaluator must still judge the report's contents.

## Quick start (no installation, no internet)

Designed for Python 3.9+ with only the standard library; the full version range is not tested. No package manager, API keys, daemon, or framework integration is required. Cross-platform production support is not claimed.

### Tested platforms (2027-01-01)

The table below records v0.1.0 results; v0.1.1 adds targeted expiry, encoding and malformed-input regressions. The initial v0.1.1 candidate results are listed separately below; the reserved-path compatibility fix is not yet verified by a new hosted CI run. Older platform results are not confirmation of the latest candidate.

| v0.1.1 platform | Python | Actual CLI/integration and clock tests |
| --- | --- | --- |
| Linux x86-64 | CPython 3.12.16 | 53 passed, 0 skipped, 0 failed |
| Windows x64 | — | Not retested |
| macOS | — | Not tested |

| v0.1.1 reserved-path compatibility fix | Python | Actual local results |
| --- | --- | --- |
| Linux x86-64 | CPython 3.12.16 | 57 passed, 0 skipped, 0 failed |
| Linux x86-64 | CPython 3.13.5 | 57 passed, 0 skipped, 0 failed |
| Windows x64 | — | Updated candidate not retested |
| macOS | — | Updated candidate not retested |

Both local runs used warnings-as-errors. The earlier hosted candidate passed on Windows but failed on Ubuntu/macOS due to the deprecated or removed pathlib reserved-name API. The new compatibility fix requires a fresh hosted CI run before claiming those platforms pass.

| Platform | Python | Actual CLI results |
| --- | --- | --- |
| Linux x86-64 | CPython 3.12.16 | 46 passed, 0 skipped, 0 failed; independently repeated |
| Windows x64 | CPython 3.12.14 | 42 passed, 4 skipped, 0 failed; symlink tests skipped because permission was unavailable |
| macOS | — | Not tested |

Windows symlink/reparse behavior remains unverified. These are local integration tests, not external adoption or a security certification.

From this directory, choose a **new** local directory for the synthetic demo. The generator refuses to overwrite an existing directory. It generates time-relative fixtures valid for one day.

    python demo.py demo-run
    python handoffproof.py verify --contract demo-run/contract.json --receipt demo-run/receipt.json --root demo-run --history demo-run/history.json
    python handoffproof.py verify --contract demo-run/contract.json --receipt demo-run/receipt.json --root demo-run --history demo-run/history.json --json

Expected first result: PASS, one criterion claim bound to one hash-verified artifact. JSON reports use the same exit status as human-readable output.

A deliberately modified synthetic artifact should fail (do this **only** on the disposable demo):

    python -c "from pathlib import Path; Path('demo-run/output/report.txt').write_text('Synthetic changed bytes\n', encoding='utf-8')"
    python handoffproof.py verify --contract demo-run/contract.json --receipt demo-run/receipt.json --root demo-run --history demo-run/history.json --json

Expected result: FAIL, code "hash_mismatch". Re-run the generator with a different unused directory for a fresh demo. If the directory exists, the current generator refuses it with a FileExistsError and does not overwrite it.

    python -m unittest -v test_handoffproof.py

The test suite invokes the real CLI in subprocesses and generates isolated synthetic inputs.

## Format, schema version 1

All three control files are bounded UTF-8 JSON, maximum 1 MiB per file. Objects are strict: required fields, no unknown fields, no duplicate keys or non-finite numeric values. schema_version is integer 1. IDs (including roles) are ASCII letters, digits, dot, underscore and hyphen, up to 128 characters, starting with an alphanumeric. SHA-256 values are lowercase hexadecimal strings of 64 characters. Use UTC timestamps YYYY-MM-DDTHH:MM:SS[.fraction]Z, with an optional fraction of 1–6 decimal digits.

### Contract (controller writes first and preserves exact bytes)

    {
      "schema_version": 1,
      "task_id": "job-01",
      "run_id": "run-20270101-001",
      "expected_role": "reviewer",
      "issued_at": "2027-01-01T10:00:00Z",
      "expires_at": "2027-01-01T11:00:00Z",
      "artifact_root": "output",
      "criteria": [
        {
          "id": "report-present",
          "description": "A report exists for manual inspection.",
          "artifact_ids": ["report"]
        }
      ],
      "artifacts": [
        {"id": "report", "path": "report.txt"}
      ]
    }

Dates above illustrate the schema and are not an executable fixture. demo.py makes fresh dates.

- Supply --root yourself; use a dedicated local directory, not a broad home/filesystem root. Never accept root from the worker.
- artifact_root is relative to that directory: output, nested paths, or . for the root itself. Artifact paths are relative to that artifact root. Both use forward-slash relative paths; absolute, drive-qualified, traversal, backslash, reserved-name and ambiguous paths are rejected. Windows reserved device names (including names with extensions and COM/LPT superscript digits) are rejected on every host. Python 3.13+ uses ntpath.isreserved alongside a conservative device-name check; older runtimes use the device-name check and the same component syntax rules. This is a conservative lexical policy, not a complete Windows filesystem security guarantee. Symbolic links and Windows reparse points within the validation boundary, including the boundary itself, are rejected. Trusted system-level symlink ancestors above the selected root may be canonicalized.
- Criteria and artifacts must be nonempty and unique. Every criterion requires a nonempty list of declared artifact IDs. Artifact paths must be unique (case-insensitive comparison). A contract artifact may include sha256 if the controller already knows the expected bytes; when absent the verifier checks the receipt's reported hash against the actual bytes, not a pre-authorized content digest.
- The verifier uses the contract's exact bytes, not a JSON reserialization. Preserve them.

### Receipt (worker writes after completion; controller verifies)

    {
      "schema_version": 1,
      "task_id": "job-01",
      "run_id": "run-20270101-001",
      "receipt_id": "receipt-001",
      "role": "reviewer",
      "contract_sha256": "<64 lowercase hex characters, hash of exact contract bytes>",
      "completed_at": "2027-01-01T10:05:00Z",
      "status": "PASS",
      "criteria": [
        {
          "id": "report-present",
          "status": "PASS",
          "evidence": ["report"]
        }
      ],
      "artifacts": [
        {"id": "report", "path": "report.txt", "sha256": "<64 lowercase hex characters>"}
      ]
    }

Use real digests instead of placeholders. The receipt must name precisely the expected IDs and paths and match the role and contract hash. Receipt completion must lie within the contract window, not be in the future, and verification must occur before or at expiration. The verifier checks the clock again after hashing all artifacts, immediately before constructing a PASS result; the controller remains responsible for ensuring timely acceptance. Receipt and criterion status values must be strings; malformed types are INVALID. Every required criterion must claim PASS and identify exactly its required evidence. Every declared file must be a regular file and match the receipt's SHA-256 (and the expected artifact hash in the contract if specified). No extra criteria or artifact IDs are accepted.

### Optional history (controller maintains independently)

    [
      {"task_id": "previous-task", "run_id": "previous-run", "receipt_id": "previous-receipt"}
    ]

Use an empty array for the first run. A repeated receipt ID or globally unique run ID fails. An invalid or internally duplicated history is rejected as INVALID before checking whether the current identity duplicates a valid history entry. Without --history, replay detection is **not checked**, and the CLI explicitly reports that limitation. The CLI only reads the journal; it does not append entries, lock them, attest their completeness, or implement an atomic replay gate. For a real pipeline the controller must persist and check the authoritative history atomically before accepting another handoff.

## Exit codes and scope

| Exit | Report | Meaning |
| --- | --- | --- |
| 0 | PASS | Structural checks and file integrity passed; no semantic/identity attestation. |
| 1 | FAIL | Expected/observed data differ, evidence missing, unusable file, stale/failed receipt, or duplicate run/receipt. |
| 2 | INVALID | Malformed input, invalid schema/required data, unsafe path syntax or bad command usage. |

The JSON flag emits a single object for parsed valid CLI invocations (including verification failures and invalid input files). Argparse usage errors use standard stderr/exit 2. These codes describe validation outcomes, not every possible host or runtime failure. Text output escapes characters unsupported by the output encoding; JSON uses ASCII escapes.

## Trust boundaries and limitations

- **Independent contract required.** A trusted controller must preserve the contract, choose the root, create globally unique, unpredictable run identifiers in production, authenticate workers/results using their own mechanism, and control the history. The supplied role string is not authentication. Contract SHA-256 is byte binding, not a signature.
- **Not semantic verification.** A PASS confirms structure and file integrity at verification time. An agent can claim a criterion PASS while the artifact says something misleading. The controller must evaluate the content and the actual business/operational outcome separately. No proof of factual truth, test quality, or action execution is inferred.
- If the same malicious party can author both contract and receipt, choose the root, alter the history, or substitute artifacts and claims, this tool cannot establish trust. It is not a security sandbox, a policy engine, a malware scanner, an identity service, or a defense against compromised agents.
- Use quiescent, independently controlled local directories. The verifier checks path components and final file identity/metadata, but is not claimed to eliminate concurrent filesystem substitution races, bind mounts, hardlinks, malicious filesystems, or malicious host behavior. The caller must enforce OS isolation/permissions. No transport is implemented; a network-mounted filesystem is outside the tested scope. The artifact hashes are streamed; enormous artifacts can still consume time.
- Receipt timestamps are claims checked against an independent contract window and the verifier's local clock. They are not cryptographically attested timestamps. No persistent replay prevention or signing exists.
- No production integration, automated multi-agent framework integration, macOS integration test, or third-party security audit has been performed. See the tested-platform matrix above. In one internal, manually coordinated review handoff, the controller created the contract first, a separate reviewer produced a real review artifact and receipt, and the CLI accepted the matching evidence. After the controller recorded the accepted identity in its history, the identical receipt was rejected as a duplicate (exit 1). The controller also inspected the review content separately. This is a bounded demonstration of the workflow, not evidence of external users or automatic replay protection.

## Files

- handoffproof.py — CLI and validation logic.
- demo.py — disposable synthetic fixture generator (no pre-existing files).
- test_handoffproof.py — end-to-end CLI integration tests.
- LICENSE — MIT.
- .gitignore — local bytecode and disposable demo directories.
