"""Live Pytest E2E tests for pytest-quarantine plugin.

Spawns real `pytest` subprocesses against an in-process stub Quarantine Platform API + S3 server
to prove end-to-end:
1. `soft_fail` masking (authoritative `ci_verdict=pass` overrides native exit 1 -> exit 0 + muted summary).
2. Presigned S3 upload via `quarantine_attach` ONLY for failing tests (passing attachments never uploaded).
3. True discovery-time `skip` mode via `pytest_collection_modifyitems` + `pytest_deselected`:
   - Zero native `skipped` rows in `--junitxml`
   - Skipped test body never executes (sentinel absent)
   - Same-named test in another file still executes and passes
   - Exact `skipped_by_manifest` + `manifest_version` reported to `/ingest/runs`
4. Strict CI fail-open on 503 outage (preserves native Pytest exit code 1 + warning on stderr).
5. Non-CI `burn_in` run type bypasses skip manifest exclusion so quarantined spec executes.
"""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any


class _StubState:
    def __init__(self) -> None:
        self.api_mode = "normal"
        self.art_seq = 0
        self.uploaded_objects: dict[str, tuple[str, bytes]] = {}
        self.last_ingest: dict[str, Any] | None = None
        self.s3_base_url = ""


def _start_servers() -> tuple[
    http.server.ThreadingHTTPServer,
    http.server.ThreadingHTTPServer,
    _StubState,
]:
    state = _StubState()

    class _S3Handler(http.server.BaseHTTPRequestHandler):
        def do_PUT(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            state.uploaded_objects[self.path] = (self.headers.get("Content-Type", ""), body)
            self.send_response(200)
            self.end_headers()

        def log_message(self, fmt: str, *args: object) -> None:
            pass

    class _APIHandler(http.server.BaseHTTPRequestHandler):
        def _send_json(self, status: int, obj: dict[str, Any]) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if state.api_mode == "down":
                self._send_json(503, {"error": "simulated outage"})
                return
            if self.path.startswith("/api/v1/repos/repo-py/quarantine-manifest"):
                self._send_json(
                    200,
                    {
                        "repo_id": "repo-py",
                        "repo_github_full_name": "acme/pytest-tier1",
                        "manifest_version": "mv1_pytest_e2e_01",
                        "generated_at": "2027-01-01T00:00:00Z",
                        "items": [
                            {
                                "quarantine_record_id": "qr-py-skip-1",
                                "test_spec_id": "spec-py-skip-1",
                                "test_key": "tk-py-skip-1",
                                "suite": "pytest-backend",
                                "file_path": "tests/test_billing.py",
                                "describe_hierarchy": ["TestCheckout"],
                                "test_title": "test_skip_target[usd]",
                                "canonical_name": "TestCheckout > test_skip_target[usd]",
                                "variant_key": "py312",
                                "current_state": "QUARANTINED",
                                "enforcement_mode": "skip",
                            },
                            {
                                "quarantine_record_id": "qr-py-skip-2",
                                "test_spec_id": "spec-py-skip-2",
                                "test_key": "tk-py-skip-2",
                                "suite": "pytest-backend",
                                "file_path": "tests/test_unittest_cases.py",
                                "describe_hierarchy": ["TestAlpha"],
                                "test_title": "test_save",
                                "canonical_name": "TestAlpha > test_save",
                                "variant_key": "py312",
                                "current_state": "QUARANTINED",
                                "enforcement_mode": "skip",
                            },
                        ],
                    },
                )
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            if state.api_mode == "down":
                self._send_json(503, {"error": "simulated outage"})
                return

            if self.path == "/api/v1/artifacts/presign":
                state.art_seq += 1
                payload = json.loads(raw)
                art_id = f"30000000-0000-0000-0000-00000000000{state.art_seq}"
                obj_key = f"orgs/org-py/repos/repo-py/runs/pending/{art_id}/{payload['filename']}"
                self._send_json(
                    201,
                    {
                        "artifact_id": art_id,
                        "repo_id": payload["repo_id"],
                        "object_key": obj_key,
                        "name": payload["name"],
                        "filename": payload["filename"],
                        "content_type": payload["content_type"],
                        "size_bytes": payload["size_bytes"],
                        "upload": {
                            "method": "PUT",
                            "url": f"{state.s3_base_url}/bucket/{obj_key}",
                            "headers": {
                                "Content-Type": payload["content_type"],
                                "Content-Length": str(payload["size_bytes"]),
                            },
                            "expires_at": "2027-01-01T01:00:00Z",
                        },
                    },
                )
                return

            if self.path == "/api/v1/ingest/runs":
                payload = json.loads(raw)
                state.last_ingest = payload
                results = []
                for idx, obs in enumerate(payload["observations"]):
                    raw_out = obs["raw_outcome"]
                    if raw_out == "skipped_by_manifest":
                        eff = "SKIPPED_BY_MANIFEST"
                    elif raw_out == "failed":
                        eff = "QUARANTINED_KNOWN"
                    else:
                        eff = "PASSED"
                    canon = " > ".join([*(obs.get("describe_hierarchy") or []), obs["test_title"]])
                    results.append(
                        {
                            "test_spec_id": f"spec-{idx}",
                            "test_key": f"tk-{idx}",
                            "file_path": obs["file_path"],
                            "canonical_name": canon,
                            "variant_key": obs.get("variant", ""),
                            "raw_outcome": raw_out,
                            "effective_outcome": eff,
                            "structural_hash": "hash-known" if raw_out == "failed" else None,
                            "spec_state": "HEALTHY" if eff == "PASSED" else "QUARANTINED",
                        }
                    )
                self._send_json(
                    201,
                    {
                        "run_id": "run-py-e2e-1",
                        "repo_id": payload["repo_id"],
                        "repo_github_full_name": "acme/pytest-tier1",
                        "ci_verdict": "pass",
                        "manifest_version": payload.get("manifest_version"),
                        "policy_overrides_active": {"non_default_keys": []},
                        "summary": {
                            "total": len(results),
                            "passed": sum(1 for r in results if r["effective_outcome"] == "PASSED"),
                            "skipped": 0,
                            "skipped_by_manifest": sum(
                                1 for r in results if r["effective_outcome"] == "SKIPPED_BY_MANIFEST"
                            ),
                            "quarantined_known": sum(
                                1 for r in results if r["effective_outcome"] == "QUARANTINED_KNOWN"
                            ),
                            "quarantined_drift": 0,
                            "unquarantined_failures": 0,
                            "regression_escalated_failures": 0,
                            "run_errors": 0,
                        },
                        "results": results,
                    },
                )
                return

            self._send_json(404, {"error": "not found"})

        def log_message(self, fmt: str, *args: object) -> None:
            pass

    s3_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _S3Handler)
    api_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _APIHandler)
    state.s3_base_url = f"http://127.0.0.1:{s3_srv.server_port}"

    threading.Thread(target=s3_srv.serve_forever, daemon=True).start()
    threading.Thread(target=api_srv.serve_forever, daemon=True).start()
    return api_srv, s3_srv, state


class TestPytestLiveE2E(unittest.TestCase):
    def test_end_to_end_soft_fail_artifacts_discovery_skip_burnin_and_fail_open(self) -> None:
        api_srv, s3_srv, state = _start_servers()
        api_url = f"http://127.0.0.1:{api_srv.server_port}"

        try:
            with tempfile.TemporaryDirectory(prefix="qp-pytest-e2e-") as tmp:
                root = Path(tmp)
                tests_dir = root / "tests"
                tests_dir.mkdir()
                sentinel_path = root / "skip-target-ran.flag"
                junit_path = root / "junit.xml"

                (tests_dir / "test_billing.py").write_text(
                    f"""
from pathlib import Path
import pytest

class TestCheckout:
    def test_healthy_pass(self, quarantine_attach, tmp_path):
        p = tmp_path / "pass.log"
        p.write_text("pass-log-must-not-upload", encoding="utf-8")
        quarantine_attach("pass-log", p)
        assert 1 + 1 == 2

    @pytest.mark.parametrize("currency", ["usd"])
    def test_flaky_charge(self, currency, quarantine_attach, tmp_path):
        f = tmp_path / "gateway.log"
        f.write_text("pytest-gateway-503-log", encoding="utf-8")
        quarantine_attach("gateway-log", f, filename="custom-gateway.log")
        quarantine_attach(
            "error-context",
            body="# Pytest Failure Context\\nstatus=503",
            filename="error-context.md",
            content_type="text/markdown",
        )
        assert 503 == 200, f"charge failed for {{currency}}"

    @pytest.mark.parametrize("currency", ["usd"])
    def test_skip_target(self, currency):
        Path({str(sentinel_path)!r}).write_text("EXECUTED", encoding="utf-8")
        assert currency == "usd"
""",
                    encoding="utf-8",
                )

                (tests_dir / "test_other.py").write_text(
                    """
import pytest

class TestCheckout:
    @pytest.mark.parametrize("currency", ["usd"])
    def test_skip_target(self, currency):
        assert currency == "usd"
""",
                    encoding="utf-8",
                )

                # Two unittest.TestCase subclasses sharing the same method name: skipping
                # TestAlpha.test_save MUST preserve TestBeta.test_save (UnitTestCase hierarchy).
                (tests_dir / "test_unittest_cases.py").write_text(
                    """
import unittest

class TestAlpha(unittest.TestCase):
    def test_save(self):
        self.assertTrue(True)

class TestBeta(unittest.TestCase):
    def test_save(self):
        self.assertTrue(True)
""",
                    encoding="utf-8",
                )

                base_env = {
                    **os.environ,
                    "QUARANTINE_API_URL": api_url,
                    "QUARANTINE_API_KEY": "qtk_live_py_e2e",
                    "QUARANTINE_REPO_ID": "repo-py",
                    "QUARANTINE_SUITE": "pytest-backend",
                    "QUARANTINE_VARIANT": "py312",
                    "QUARANTINE_RUN_TYPE": "ci",
                    "QUARANTINE_SKIP_MANIFEST": "true",
                    "NO_COLOR": "1",
                }

                # Run 1: Normal CI run with --junitxml
                run1 = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "pytest",
                        "--quarantine",
                        "--quarantine-allow-insecure-loopback",
                        f"--junitxml={junit_path}",
                    ],
                    cwd=root,
                    env=base_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )

                if run1.returncode != 0:
                    self.fail(
                        f"Expected Pytest exit 0 on ci_verdict=pass, got {run1.returncode}\n"
                        f"STDOUT:\n{run1.stdout}\nSTDERR:\n{run1.stderr}"
                    )

                self.assertIn("[QUARANTINED] TestCheckout > test_flaky_charge[usd] [py312]", run1.stdout)
                self.assertIn("[SKIPPED] TestCheckout > test_skip_target[usd] [py312]", run1.stdout)
                self.assertFalse(
                    sentinel_path.exists(),
                    "Deselected skip-manifest test body MUST NOT execute",
                )

                # Native JUnit XML MUST have 0 skipped rows and 4 executed tests (2 billing + 1 other + 1 TestBeta).
                tree = ET.parse(junit_path)
                suite_el = tree.find(".//testsuite")
                self.assertIsNotNone(suite_el)
                assert suite_el is not None
                self.assertEqual(suite_el.attrib.get("skipped", "0"), "0")
                self.assertEqual(suite_el.attrib.get("tests"), "4")

                self.assertIsNotNone(state.last_ingest)
                assert state.last_ingest is not None
                self.assertEqual(state.last_ingest.get("manifest_version"), "mv1_pytest_e2e_01")
                obs = state.last_ingest["observations"]
                self.assertEqual(len(obs), 6)

                skipped_obs = [o for o in obs if o["raw_outcome"] == "skipped_by_manifest"]
                self.assertEqual(len(skipped_obs), 2)
                billing_skip = [o for o in skipped_obs if o["file_path"] == "tests/test_billing.py"][0]
                self.assertEqual(billing_skip["describe_hierarchy"], ["TestCheckout"])
                self.assertEqual(billing_skip["test_title"], "test_skip_target[usd]")

                alpha_skip = [o for o in skipped_obs if o["file_path"] == "tests/test_unittest_cases.py"][0]
                self.assertEqual(alpha_skip["describe_hierarchy"], ["TestAlpha"])
                self.assertEqual(alpha_skip["test_title"], "test_save")

                beta_obs = [
                    o
                    for o in obs
                    if o["file_path"] == "tests/test_unittest_cases.py"
                    and o["describe_hierarchy"] == ["TestBeta"]
                ]
                self.assertEqual(len(beta_obs), 1)
                self.assertEqual(beta_obs[0]["raw_outcome"], "passed")

                other_obs = [
                    o
                    for o in obs
                    if o["file_path"] == "tests/test_other.py"
                    and o["test_title"] == "test_skip_target[usd]"
                ]
                self.assertEqual(len(other_obs), 1)
                self.assertEqual(other_obs[0]["raw_outcome"], "passed")

                failed_obs = [o for o in obs if o["raw_outcome"] == "failed"]
                self.assertEqual(len(failed_obs), 1)
                self.assertEqual(failed_obs[0]["error_type"], "AssertionError")
                art_names = [a["name"] for a in failed_obs[0].get("artifacts", [])]
                self.assertIn("gateway-log", art_names)
                self.assertIn("error-context", art_names)

                uploaded_bodies = [body.decode("utf-8") for _, body in state.uploaded_objects.values()]
                self.assertIn("pytest-gateway-503-log", uploaded_bodies)
                self.assertTrue(
                    any(k.endswith("/custom-gateway.log") for k in state.uploaded_objects),
                    f"Expected custom filename on uploaded file artifact, got {list(state.uploaded_objects)}",
                )
                self.assertTrue(any("Pytest Failure Context" in b for b in uploaded_bodies))
                self.assertNotIn("pass-log-must-not-upload", uploaded_bodies)

                # Run 1b: --collect-only MUST NOT ingest any fake CI run!
                state.last_ingest = None
                run_collect = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "pytest",
                        "--collect-only",
                        "--quarantine",
                        "--quarantine-allow-insecure-loopback",
                    ],
                    cwd=root,
                    env=base_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(run_collect.returncode, 0)
                self.assertIsNone(
                    state.last_ingest,
                    "pytest --collect-only MUST NOT call POST /api/v1/ingest/runs",
                )

                # Run 2: Simulated API 503 outage -> MUST fail open and preserve native exit code 1!
                state.api_mode = "down"
                run2 = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "pytest",
                        "--quarantine",
                        "--quarantine-allow-insecure-loopback",
                    ],
                    cwd=root,
                    env=base_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(run2.returncode, 1, "API 503 must fail open to native Pytest exit 1")
                self.assertIn("fail-open", run2.stderr)

                # Run 3: burn_in run type MUST bypass skip manifest so test_skip_target executes!
                state.api_mode = "normal"
                sentinel_path.unlink(missing_ok=True)
                run3 = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "pytest",
                        "--quarantine",
                        "--quarantine-run-type=burn_in",
                        "--quarantine-allow-insecure-loopback",
                    ],
                    cwd=root,
                    env=base_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(run3.returncode, 0)
                self.assertTrue(
                    sentinel_path.exists(),
                    "burn_in run_type MUST bypass skip manifest and execute quarantined test",
                )
        finally:
            api_srv.shutdown()
            api_srv.server_close()
            s3_srv.shutdown()
            s3_srv.server_close()


if __name__ == "__main__":
    unittest.main()
