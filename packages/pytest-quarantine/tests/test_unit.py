"""Unit tests for pytest-quarantine transport, security, identity, and formatting."""

from __future__ import annotations

import http.server
import os
import tempfile
import threading
import unittest
from pathlib import Path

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


class _FakeItem:
    def __init__(self, path: str, classes: list[str], name: str, nodeid: str) -> None:
        self.path = Path(path)
        self.name = name
        self.nodeid = nodeid
        self._chain = [_FakeClassNode(c) for c in classes]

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
