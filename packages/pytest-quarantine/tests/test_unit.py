"""Unit tests for pytest-quarantine transport, security, identity, and formatting."""

from __future__ import annotations

import http.server
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

import pytest

from pytest_quarantine import (
    QuarantineAPIClient,
    QuarantineAPIError,
    extract_pytest_identity,
    format_ingest_summary,
    resolve_uploadable_content_type,
    strip_ansi,
    validate_endpoint_url,
)


class _FakeClassNode:
    def __init__(self, name: str) -> None:
        self.name = name


_FakeClassNode.__name__ = "Class"


class _FakeUnitTestCaseNode:
    def __init__(self, name: str) -> None:
        self.name = name


_FakeUnitTestCaseNode.__name__ = "UnitTestCase"


class _FakeItem:
    def __init__(
        self,
        path: str,
        classes: list[str],
        name: str,
        nodeid: str,
        *,
        use_unittest_node: bool = False,
    ) -> None:
        self.path = Path(path)
        self.name = name
        self.nodeid = nodeid
        node_cls = _FakeUnitTestCaseNode if use_unittest_node else _FakeClassNode
        self._chain = [node_cls(c) for c in classes]

    def listchain(self) -> list[object]:
        return self._chain


class TestTransportAndSecurity(unittest.TestCase):
    def test_validate_endpoint_url_enforces_https_and_loopback_opt_in(self) -> None:
        self.assertEqual(
            validate_endpoint_url("https://api.quarantine.example"),
            "https://api.quarantine.example",
        )
        with self.assertRaises(ValueError):
            validate_endpoint_url("http://api.quarantine.example", allow_insecure_loopback=True)
        with self.assertRaises(ValueError):
            validate_endpoint_url("http://127.0.0.1:8080", allow_insecure_loopback=False)
        self.assertEqual(
            validate_endpoint_url("http://127.0.0.1:8080", allow_insecure_loopback=True),
            "http://127.0.0.1:8080",
        )
        self.assertEqual(
            validate_endpoint_url("http://localhost:8080", allow_insecure_loopback=True),
            "http://localhost:8080",
        )
        self.assertEqual(
            validate_endpoint_url("http://[::1]:8080", allow_insecure_loopback=True),
            "http://[::1]:8080",
        )
        with self.assertRaises(ValueError):
            validate_endpoint_url("https://user:pass@api.quarantine.example")
        with self.assertRaises(ValueError):
            validate_endpoint_url("https://api.quarantine.example?x=1")
        with self.assertRaises(ValueError):
            validate_endpoint_url("https://api.quarantine.example#frag")
        with self.assertRaises(ValueError):
            validate_endpoint_url("https://api.quarantine.example:notaport")
        # Presigned upload URLs allow query parameters when allow_query=True, never fragments.
        self.assertEqual(
            validate_endpoint_url(
                "https://s3.example.com/obj?X-Amz-Signature=abc",
                allow_query=True,
            ),
            "https://s3.example.com/obj?X-Amz-Signature=abc",
        )
        with self.assertRaises(ValueError):
            validate_endpoint_url(
                "https://s3.example.com/obj?X-Amz-Signature=abc#frag",
                allow_query=True,
            )

    def test_blocks_http_redirects_before_forwarding_secrets(self) -> None:
        class _RedirectHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(302)
                self.send_header("Location", "https://evil.example/steal")
                self.end_headers()

            def log_message(self, fmt: str, *args: object) -> None:
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), _RedirectHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            client = QuarantineAPIClient(
                f"http://127.0.0.1:{srv.server_port}",
                "qtk_live_secret",
                allow_insecure_loopback=True,
            )
            with self.assertRaises(QuarantineAPIError) as ctx:
                client.fetch_skip_manifest("repo-1")
            self.assertEqual(ctx.exception.status, 302)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_rejects_symlinks_and_disallowed_mime_types(self) -> None:
        self.assertIsNone(resolve_uploadable_content_type("text/html", "report.html"))
        self.assertIsNone(resolve_uploadable_content_type("image/svg+xml", "icon.svg"))
        self.assertIsNone(resolve_uploadable_content_type("application/javascript", "a.js"))
        self.assertEqual(resolve_uploadable_content_type("image/png", "fail.png"), "image/png")
        self.assertEqual(resolve_uploadable_content_type(None, "error-context.md"), "text/markdown")
        self.assertEqual(resolve_uploadable_content_type(None, "trace.zip"), "application/zip")
        self.assertEqual(resolve_uploadable_content_type(None, "stderr.log"), "text/plain")

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "real.log"
            link = Path(tmp) / "link.log"
            target.write_text("secret", encoding="utf-8")
            os.symlink(target, link)

            client = QuarantineAPIClient("https://api.quarantine.example", "qtk_live_secret")
            with self.assertRaisesRegex(ValueError, "symlinks rejected"):
                client.upload_local_artifact(
                    repo_id="repo-1",
                    name="log",
                    file_path=str(link),
                    content_type="text/plain",
                )

    def test_identity_extraction_preserves_nested_classes_and_parametrized_colons(self) -> None:
        item = _FakeItem(
            path="/workspace/tests/test_billing.py",
            classes=["TestCheckout", "TestSavedCard"],
            name="test_parse[a::b]",
            nodeid="tests/test_billing.py::TestCheckout::TestSavedCard::test_parse[a::b]",
        )
        file_path, hierarchy, title = extract_pytest_identity(item, "/workspace")
        self.assertEqual(file_path, "tests/test_billing.py")
        self.assertEqual(hierarchy, ["TestCheckout", "TestSavedCard"])
        self.assertEqual(title, "test_parse[a::b]")

        # unittest.TestCase subclasses are collected as UnitTestCase nodes and MUST retain class name.
        ut_a = _FakeItem(
            path="/workspace/tests/test_cases.py",
            classes=["TestA"],
            name="test_save",
            nodeid="tests/test_cases.py::TestA::test_save",
            use_unittest_node=True,
        )
        ut_b = _FakeItem(
            path="/workspace/tests/test_cases.py",
            classes=["TestB"],
            name="test_save",
            nodeid="tests/test_cases.py::TestB::test_save",
            use_unittest_node=True,
        )
        self.assertEqual(extract_pytest_identity(ut_a, "/workspace"), ("tests/test_cases.py", ["TestA"], "test_save"))
        self.assertEqual(extract_pytest_identity(ut_b, "/workspace"), ("tests/test_cases.py", ["TestB"], "test_save"))

    def test_enforces_total_monotonic_request_deadline_on_trickling_server(self) -> None:
        class _TrickleHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                try:
                    for _ in range(15):
                        self.wfile.write(b" ")
                        self.wfile.flush()
                        time.sleep(0.06)
                except OSError:
                    pass

            def log_message(self, fmt: str, *args: object) -> None:
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TrickleHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            client = QuarantineAPIClient(
                f"http://127.0.0.1:{srv.server_port}",
                "qtk_live_secret",
                timeout_seconds=0.25,
                allow_insecure_loopback=True,
            )
            start = time.monotonic()
            with self.assertRaises(TimeoutError):
                client.fetch_skip_manifest("repo-1")
            elapsed = time.monotonic() - start
            self.assertLess(elapsed, 0.8)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_preserves_teardown_failure_alongside_call_failure_and_unexplained_exit_code(self) -> None:
        from pytest_quarantine.plugin import QuarantinePytestPlugin

        plugin = QuarantinePytestPlugin.__new__(QuarantinePytestPlugin)
        plugin.suite = "pytest"
        plugin.variant = "py312"
        plugin.tracked = {}
        plugin.run_errors = []
        plugin.pending_attachments = {}
        plugin.deselected_observations = []
        plugin.warnings = []
        plugin.summary_text = None
        plugin.manifest_version = None
        plugin.repo_id = "repo-1"
        plugin.run_type = "ci"
        plugin.upload_artifacts_for = "failed"
        plugin.upload_total_budget_seconds = 1.0
        plugin._is_xdist_worker = False

        call_rep = SimpleNamespace(
            nodeid="tests/test_a.py::test_x",
            when="call",
            duration=0.05,
            outcome="failed",
            failed=True,
            skipped=False,
            passed=False,
            longreprtext="AssertionError: call failed",
            longrepr=None,
        )
        teardown_rep = SimpleNamespace(
            nodeid="tests/test_a.py::test_x",
            when="teardown",
            duration=0.01,
            outcome="failed",
            failed=True,
            skipped=False,
            passed=False,
            longreprtext="RuntimeError: teardown exploded",
            longrepr=None,
        )
        plugin._record_report(
            rep=call_rep,
            call=None,
            file_path="tests/test_a.py",
            hierarchy=[],
            title="test_x",
            markers=[],
        )
        plugin._record_report(
            rep=teardown_rep,
            call=None,
            file_path="tests/test_a.py",
            hierarchy=[],
            title="test_x",
            markers=[],
        )
        self.assertEqual(plugin.tracked["tests/test_a.py::test_x"].outcome, "failed")
        self.assertEqual(len(plugin.run_errors), 1)
        self.assertIn("teardown error", plugin.run_errors[0]["message"])

        # Coverage-gate failure (testsfailed=1 with 0 failing observations) MUST NOT be cleared to OK.
        plugin.tracked = {}
        plugin.run_errors = []
        pass_rep = SimpleNamespace(
            nodeid="tests/test_a.py::test_ok",
            when="call",
            duration=0.01,
            outcome="passed",
            failed=False,
            skipped=False,
            passed=True,
            longreprtext="",
            longrepr=None,
        )
        plugin._record_report(
            rep=pass_rep,
            call=None,
            file_path="tests/test_a.py",
            hierarchy=[],
            title="test_ok",
            markers=[],
        )
        plugin.client = SimpleNamespace(  # type: ignore[assignment]
            ingest_run=lambda payload: {
                "run_id": "r1",
                "repo_github_full_name": "acme/py",
                "ci_verdict": "pass",
                "summary": {"total": 1, "passed": 1},
                "results": [],
            }
        )
        fake_session = SimpleNamespace(exitstatus=pytest.ExitCode.TESTS_FAILED, testsfailed=1)
        plugin.pytest_sessionfinish(fake_session, pytest.ExitCode.TESTS_FAILED)  # type: ignore[arg-type]
        self.assertEqual(fake_session.exitstatus, pytest.ExitCode.TESTS_FAILED)

    def test_xdist_controller_aggregates_forwarded_worker_reports_and_deselected(self) -> None:
        from pytest_quarantine.plugin import (
            QuarantinePytestPlugin,
            _XDIST_ATTACHMENTS_PROP,
            _XDIST_IDENTITY_PROP,
        )

        ingested: list[dict[str, object]] = []
        controller = QuarantinePytestPlugin.__new__(QuarantinePytestPlugin)
        controller.config = SimpleNamespace(rootpath="/workspace")  # type: ignore[assignment]
        controller.suite = "pytest-xdist"
        controller.variant = "py312"
        controller.repo_id = "repo-1"
        controller.run_type = "ci"
        controller.upload_artifacts_for = "failed"
        controller.upload_total_budget_seconds = 1.0
        controller.manifest_version = "mv1_xdist"
        controller.skip_items = [{"test_title": "test_skip_me"}]
        controller.tracked = {}
        controller.pending_attachments = {}
        controller.deselected_observations = []
        controller._deselected_keys = set()
        controller.run_errors = []
        controller.warnings = []
        controller.summary_text = None
        controller._is_xdist_worker = False
        controller.client = SimpleNamespace(  # type: ignore[assignment]
            upload_memory_artifact=lambda **kw: {
                "artifact_id": "art-xdist-1",
                "name": kw["name"],
                "filename": kw["filename"],
                "content_type": kw["content_type"],
                "size_bytes": len(kw["data"]),
            },
            ingest_run=lambda payload: (
                ingested.append(payload)
                or {
                    "run_id": "run-xdist",
                    "repo_github_full_name": "acme/py",
                    "ci_verdict": "pass",
                    "summary": {"total": len(payload["observations"])},
                    "results": [],
                }
            ),
            close_active_connections=lambda: None,
        )

        # 1. Controller shares manifest with worker node via workerinput.
        worker_node = SimpleNamespace(workerinput={}, workeroutput={})
        controller.pytest_configure_node(worker_node)
        self.assertEqual(worker_node.workerinput["quarantine_manifest"]["manifest_version"], "mv1_xdist")

        # 2. Controller receives forwarded worker reports (call + teardown with attachment).
        forwarded_call = SimpleNamespace(
            node=worker_node,
            nodeid="tests/test_worker.py::TestW::test_flaky",
            fspath="tests/test_worker.py",
            when="call",
            duration=0.12,
            outcome="failed",
            failed=True,
            skipped=False,
            passed=False,
            longreprtext="AssertionError: worker boom",
            longrepr=None,
            user_properties=[
                (
                    _XDIST_IDENTITY_PROP,
                    {
                        "file_path": "tests/test_worker.py",
                        "describe_hierarchy": ["TestW"],
                        "test_title": "test_flaky",
                        "markers": ["flaky"],
                    },
                )
            ],
        )
        forwarded_teardown = SimpleNamespace(
            node=worker_node,
            nodeid="tests/test_worker.py::TestW::test_flaky",
            fspath="tests/test_worker.py",
            when="teardown",
            duration=0.01,
            outcome="passed",
            failed=False,
            skipped=False,
            passed=True,
            longreprtext="",
            longrepr=None,
            user_properties=[
                (
                    _XDIST_ATTACHMENTS_PROP,
                    [
                        {
                            "name": "worker-log",
                            "content_type": "text/plain",
                            "filename": "worker.log",
                            "data": b"worker-failure-context",
                        }
                    ],
                )
            ],
        )
        controller.pytest_runtest_logreport(forwarded_call)
        controller.pytest_runtest_logreport(forwarded_teardown)

        # 3. Worker reports deselected items on shutdown.
        worker_node.workeroutput["quarantine_deselected"] = [
            {
                "suite": "pytest-xdist",
                "file_path": "tests/test_worker.py",
                "describe_hierarchy": ["TestW"],
                "test_title": "test_skip_me",
                "variant": "py312",
                "raw_outcome": "skipped_by_manifest",
                "duration_ms": 0,
                "retry_count": 0,
            }
        ]
        controller.pytest_testnodedown(worker_node, None)

        fake_session = SimpleNamespace(exitstatus=pytest.ExitCode.TESTS_FAILED, testsfailed=1)
        controller.pytest_sessionfinish(fake_session, pytest.ExitCode.TESTS_FAILED)  # type: ignore[arg-type]

        self.assertEqual(len(ingested), 1)
        obs = ingested[0]["observations"]
        assert isinstance(obs, list)
        self.assertEqual(len(obs), 2)
        self.assertEqual(obs[0]["test_title"], "test_flaky")
        self.assertEqual(obs[0]["artifacts"][0]["artifact_id"], "art-xdist-1")
        self.assertEqual(obs[1]["raw_outcome"], "skipped_by_manifest")
        self.assertEqual(fake_session.exitstatus, pytest.ExitCode.OK)

    def test_upload_budget_returns_promptly_with_daemon_threads(self) -> None:
        from pytest_quarantine.plugin import QuarantinePytestPlugin, _AttachmentCandidate

        class _SlowUploadHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                time.sleep(1.5)
                try:
                    self.send_response(503)
                    self.end_headers()
                except OSError:
                    pass

            def log_message(self, fmt: str, *args: object) -> None:
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SlowUploadHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            plugin = QuarantinePytestPlugin.__new__(QuarantinePytestPlugin)
            plugin.repo_id = "repo-1"
            plugin.warnings = []
            plugin.upload_total_budget_seconds = 0.15
            plugin.client = QuarantineAPIClient(
                f"http://127.0.0.1:{srv.server_port}",
                "qtk_live_secret",
                timeout_seconds=1.0,
                allow_insecure_loopback=True,
            )
            obs: dict[str, object] = {}
            cand = _AttachmentCandidate(
                name="slow-log",
                content_type="text/plain",
                filename="slow.log",
                data=b"hello",
            )
            start = time.monotonic()
            uploaded, failed = plugin._upload_artifacts_fail_open([(obs, cand)])
            elapsed = time.monotonic() - start
            self.assertEqual(uploaded, 0)
            self.assertGreaterEqual(failed, 0)
            self.assertLess(elapsed, 0.7)
            non_daemon_upload_threads = [
                t for t in threading.enumerate() if t.name.startswith("qp-upload-") and not t.daemon
            ]
            self.assertEqual(non_daemon_upload_threads, [])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_skip_manifest_matching_prevents_delimiter_collisions(self) -> None:
        from pytest_quarantine.plugin import QuarantinePytestPlugin

        plugin = QuarantinePytestPlugin.__new__(QuarantinePytestPlugin)
        plugin.variant = "py312"
        plugin.skip_items = [
            {
                "file_path": "tests/test_delim.py",
                "describe_hierarchy": ["A", "B"],
                "test_title": "C",
                "canonical_name": "A > B > C",
                "variant_key": "*",
            }
        ]
        self.assertTrue(plugin._matches_skip_manifest("tests/test_delim.py", ["A", "B"], "C"))
        self.assertFalse(plugin._matches_skip_manifest("tests/test_delim.py", ["A"], "B > C"))

    def test_formatter_strips_ansi_and_renders_shadow_and_pending_approvals(self) -> None:
        self.assertEqual(
            strip_ansi("\x1b[31mboom\x1b[0m \x1b]8;;https://x\x07link\x1b]8;;\x07"),
            "boom link",
        )
        out = format_ingest_summary(
            {
                "run_id": "run-py-1",
                "repo_id": "repo-1",
                "repo_github_full_name": "acme/py-svc",
                "ci_verdict": "fail",
                "shadow_mode": True,
                "shadow_verdict": "pass",
                "pending_approvals_count": 3,
                "manifest_version": "mv1_py_01",
                "policy_overrides_active": {"non_default_keys": ["burn_in_runs"]},
                "summary": {
                    "total": 2,
                    "passed": 0,
                    "skipped": 0,
                    "skipped_by_manifest": 1,
                    "quarantined_known": 1,
                    "quarantined_drift": 0,
                    "unquarantined_failures": 0,
                    "regression_escalated_failures": 0,
                    "run_errors": 1,
                },
                "results": [
                    {
                        "canonical_name": "TestCheckout > test_charge[usd]",
                        "variant_key": "py312",
                        "file_path": "tests/test_billing.py",
                        "effective_outcome": "QUARANTINED_KNOWN",
                    },
                    {
                        "canonical_name": "TestCheckout > test_refund[usd]",
                        "variant_key": "py312",
                        "file_path": "tests/test_billing.py",
                        "effective_outcome": "SKIPPED_BY_MANIFEST",
                    },
                ],
                "run_errors": [{"message": "\x1b[31mSyntaxError: bad import\x1b[0m\nline 2"}],
            },
            colors=False,
            uploaded_artifacts_count=2,
        )
        self.assertIn("shadow mode active", out)
        self.assertIn("pending human approvals: 3", out)
        self.assertIn("[QUARANTINED] TestCheckout > test_charge[usd] [py312]", out)
        self.assertIn("[SKIPPED] TestCheckout > test_refund[usd] [py312]", out)
        self.assertIn("[RUN ERROR] SyntaxError: bad import", out)
        self.assertNotIn("\x1b[", out)


if __name__ == "__main__":
    unittest.main()
