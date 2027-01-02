"""Pytest Tier 1 Plugin (`pytest-quarantine`).

Strictly enforces Invariants #6, #11, and #23:
- Pure observation during execution (zero local quarantine decisions, zero disk caches).
- True discovery-time `skip` mode via `pytest_collection_modifyitems` + `pytest_deselected`
  (zero native `skipped` rows in Pytest console or JUnit XML; exact `skipped_by_manifest` +
  `manifest_version` reporting).
- Presigned S3/R2 artifact upload via the `quarantine_attach` fixture ONLY for failing tests
  (or `run_type='diagnose'`), with bounded total wall-clock budget and fail-fast circuit breaker.
- Obeys authoritative `ci_verdict` from `POST /api/v1/ingest/runs`, failing open (preserving
  native Pytest exit status) on any API timeout (>3s), 5xx, malformed response, or missing config.
"""

from __future__ import annotations

import os
import platform
import queue
import re
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

import pytest

from .client import (
    DEFAULT_API_TIMEOUT_SECONDS,
    DEFAULT_ARTIFACT_UPLOAD_TIMEOUT_SECONDS,
    DEFAULT_MAX_ARTIFACT_SIZE_BYTES,
    QuarantineAPIClient,
    QuarantineAPIError,
)
from .extract import (
    canonical_name_from_parts,
    default_filename_for_artifact,
    extract_error_details,
    extract_pytest_identity,
    is_failure_outcome,
    is_timeout_failure,
    normalize_relative_path,
    parse_identity_from_nodeid,
    resolve_manifest_identity,
    resolve_uploadable_content_type,
    strip_ansi,
)
from .formatter import format_ingest_summary

DEFAULT_SUITE = "pytest"
DEFAULT_ARTIFACT_CONCURRENCY = 4
_MAX_INT32 = 2147483647
_XDIST_IDENTITY_PROP = "__quarantine_identity__"
_XDIST_ATTACHMENTS_PROP = "__quarantine_attachments__"
_XDIST_MAX_INLINE_ATTACHMENT_BYTES = 512 * 1024
_PR_REF_RE = re.compile(r"^refs/pull/(\d+)/")
_STRICT_DIGITS_RE = re.compile(r"^\d+$")
_PLUGIN_KEY = pytest.StashKey["QuarantinePytestPlugin | None"]()


@dataclass
class _AttachmentCandidate:
    name: str
    content_type: str
    filename: str
    file_path: str | None = None
    data: bytes | None = None


@dataclass
class _TrackedTest:
    nodeid: str
    suite: str
    file_path: str
    describe_hierarchy: list[str]
    test_title: str
    variant: str
    duration_ms: int = 0
    attempts: int = 0
    had_failure: bool = False
    outcome: str = "passed"
    error_type: str = ""
    error_message: str = ""
    stack_trace: str = ""
    markers: list[str] = field(default_factory=list)
    attachments: list[_AttachmentCandidate] = field(default_factory=list)


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("quarantine", "Quarantine Platform Tier 1 integration")
    group.addoption(
        "--quarantine",
        action="store_true",
        default=False,
        help="Enable Quarantine Platform Tier 1 observation reporting and manifest skip exclusion.",
    )
    group.addoption(
        "--no-quarantine",
        action="store_true",
        default=False,
        help="Explicitly disable Quarantine Platform plugin even when QUARANTINE_* env vars are set.",
    )
    group.addoption(
        "--quarantine-api-url",
        action="store",
        default=None,
        help="Quarantine Platform API base URL (env: QUARANTINE_API_URL).",
    )
    group.addoption(
        "--quarantine-repo-id",
        action="store",
        default=None,
        help="Quarantine Platform repository UUID (env: QUARANTINE_REPO_ID).",
    )
    group.addoption(
        "--quarantine-suite",
        action="store",
        default=None,
        help="Logical test suite name (default: pytest; env: QUARANTINE_SUITE).",
    )
    group.addoption(
        "--quarantine-variant",
        action="store",
        default=None,
        help="Optional runtime variant label, e.g. py312-linux (env: QUARANTINE_VARIANT).",
    )
    group.addoption(
        "--quarantine-run-type",
        action="store",
        default=None,
        choices=["ci", "quarantine_rerun", "burn_in", "diagnose"],
        help="Run classification (default: ci; env: QUARANTINE_RUN_TYPE).",
    )
    group.addoption(
        "--quarantine-timeout-ms",
        action="store",
        type=int,
        default=None,
        help="API request timeout in milliseconds (default: 3000; env: QUARANTINE_TIMEOUT_MS).",
    )
    group.addoption(
        "--quarantine-no-skip-manifest",
        action="store_true",
        default=False,
        help="Disable pre-run discovery-time skip manifest exclusion.",
    )
    group.addoption(
        "--quarantine-upload-artifacts-for",
        action="store",
        default="failed",
        choices=["failed", "all"],
        help="Upload attached artifacts only for failing tests (default) or all tests.",
    )
    group.addoption(
        "--quarantine-allow-insecure-loopback",
        action="store_true",
        default=False,
        help="Allow plain http:// ONLY for localhost/127.0.0.1/::1 during local dev/tests.",
    )


def pytest_configure(config: pytest.Config) -> None:
    if config.getoption("--no-quarantine") or bool(getattr(config.option, "collectonly", False)):
        config.stash[_PLUGIN_KEY] = None
        return

    explicit = bool(config.getoption("--quarantine"))
    api_url = _opt_or_env(config, "--quarantine-api-url", "QUARANTINE_API_URL")
    # Read API key strictly from environment (never CLI argv) so secrets never leak in ps/CI logs.
    api_key = os.environ.get("QUARANTINE_API_KEY", "").strip()
    repo_id = _opt_or_env(config, "--quarantine-repo-id", "QUARANTINE_REPO_ID")

    if not explicit and not (api_url and api_key and repo_id):
        config.stash[_PLUGIN_KEY] = None
        return

    plugin = QuarantinePytestPlugin(
        config=config,
        api_url=api_url,
        api_key=api_key,
        repo_id=repo_id,
    )
    config.stash[_PLUGIN_KEY] = plugin
    config.pluginmanager.register(plugin, name="quarantine-platform-runtime")


def pytest_unconfigure(config: pytest.Config) -> None:
    plugin = config.stash.get(_PLUGIN_KEY, None)
    if plugin is not None:
        config.pluginmanager.unregister(plugin)
        config.stash[_PLUGIN_KEY] = None


@pytest.fixture
def quarantine_attach(request: pytest.FixtureRequest) -> Callable[..., None]:
    """Fixture allowing Pytest tests to attach failure evidence (screenshots, logs, traces, JSON).

    Attachments are uploaded via presigned S3/R2 URLs ONLY when the test fails
    (or when `--quarantine-run-type=diagnose`).
    """

    def _attach(
        name: str,
        path: str | os.PathLike[str] | None = None,
        *,
        body: str | bytes | None = None,
        filename: str | None = None,
        content_type: str | None = None,
    ) -> None:
        plugin = request.config.stash.get(_PLUGIN_KEY, None)
        if plugin is None:
            return
        plugin.record_attachment(
            request.node.nodeid,
            name=name,
            file_path=str(path) if path is not None else None,
            body=body,
            filename=filename,
            content_type=content_type,
        )

    return _attach


class QuarantinePytestPlugin:
    """Runtime plugin handling manifest deselection, observation capture, upload, and verdict."""

    def __init__(
        self,
        *,
        config: pytest.Config,
        api_url: str,
        api_key: str,
        repo_id: str,
    ) -> None:
        self.config = config
        self.api_url = api_url
        self.api_key = api_key
        self.repo_id = repo_id
        self.suite = (
            _opt_or_env(config, "--quarantine-suite", "QUARANTINE_SUITE") or DEFAULT_SUITE
        )
        self.variant = _opt_or_env(config, "--quarantine-variant", "QUARANTINE_VARIANT")
        self.run_type = _resolve_run_type(
            config.getoption("--quarantine-run-type") or os.environ.get("QUARANTINE_RUN_TYPE", "")
        )
        self.allow_insecure_loopback = bool(
            config.getoption("--quarantine-allow-insecure-loopback")
            or _env_truthy("QUARANTINE_ALLOW_INSECURE_LOOPBACK")
        )
        self.timeout_seconds = _resolve_timeout_seconds(
            config.getoption("--quarantine-timeout-ms")
        )
        self.upload_artifacts_for = str(
            config.getoption("--quarantine-upload-artifacts-for") or "failed"
        )
        self.skip_manifest_enabled = not _is_skip_manifest_bypassed(
            bool(config.getoption("--quarantine-no-skip-manifest")),
            self.run_type,
        )

        self.client: QuarantineAPIClient | None = None
        self.warnings: list[str] = []
        self.summary_text: str | None = None

        self.manifest_version: str | None = None
        self.skip_items: list[dict[str, Any]] = []
        self.deselected_observations: list[dict[str, Any]] = []
        self.tracked: dict[str, _TrackedTest] = {}
        self.pending_attachments: dict[str, list[_AttachmentCandidate]] = {}
        self.run_errors: list[dict[str, str]] = []
        self._deselected_keys: set[tuple[str, tuple[str, ...], str, str]] = set()
        self._is_xdist_worker = bool(os.environ.get("PYTEST_XDIST_WORKER"))
        self.upload_total_budget_seconds = max(DEFAULT_ARTIFACT_UPLOAD_TIMEOUT_SECONDS, 20.0)

        if self._is_xdist_worker:
            # In pytest-xdist workers, inherit the controller's live skip manifest snapshot via
            # workerinput so collection matches deterministically without duplicate API calls.
            workerinput = getattr(config, "workerinput", None) or {}
            inherited = workerinput.get("quarantine_manifest")
            if isinstance(inherited, dict):
                mv = inherited.get("manifest_version")
                items = inherited.get("skip_items")
                if isinstance(mv, str) and isinstance(items, list):
                    self.manifest_version = mv
                    self.skip_items = [i for i in items if isinstance(i, dict)]
            return

        if not self.api_url or not self.api_key or not self.repo_id:
            self._warn(
                "fail-open: missing apiUrl, apiKey, or repoId; preserving native Pytest exit code"
            )
            return

        try:
            self.client = QuarantineAPIClient(
                self.api_url,
                self.api_key,
                timeout_seconds=self.timeout_seconds,
                artifact_upload_timeout_seconds=DEFAULT_ARTIFACT_UPLOAD_TIMEOUT_SECONDS,
                allow_insecure_loopback=self.allow_insecure_loopback,
            )
        except Exception as exc:
            self._warn(f"fail-open: invalid configuration ({exc})")
            self.client = None
            return

        # Fetch ephemeral live skip manifest once on the controller before collection.
        if self.skip_manifest_enabled:
            self._fetch_skip_manifest_fail_open()

    @pytest.hookimpl(optionalhook=True)
    def pytest_configure_node(self, node: Any) -> None:
        """pytest-xdist controller hook: share the single live skip manifest with each worker."""
        workerinput = getattr(node, "workerinput", None)
        if isinstance(workerinput, dict) and self.manifest_version:
            workerinput["quarantine_manifest"] = {
                "manifest_version": self.manifest_version,
                "skip_items": self.skip_items,
            }

    @pytest.hookimpl(optionalhook=True)
    def pytest_testnodedown(self, node: Any, error: Any) -> None:
        """pytest-xdist controller hook: aggregate worker-deselected manifest observations."""
        workeroutput = getattr(node, "workeroutput", None)
        if not isinstance(workeroutput, dict):
            return
        worker_deselected = workeroutput.get("quarantine_deselected")
        if not isinstance(worker_deselected, list):
            return
        for obs in worker_deselected:
            if not isinstance(obs, dict):
                continue
            key = (
                str(obs.get("file_path") or ""),
                tuple(str(d) for d in (obs.get("describe_hierarchy") or [])),
                str(obs.get("test_title") or ""),
                str(obs.get("variant") or ""),
            )
            if key not in self._deselected_keys:
                self._deselected_keys.add(key)
                self.deselected_observations.append(obs)

    def _warn(self, message: str) -> None:
        line = f"[pytest-quarantine] {message}"
        self.warnings.append(line)
        print(line, file=sys.stderr)

    def _fetch_skip_manifest_fail_open(self) -> None:
        if self.client is None:
            return
        try:
            manifest = self.client.fetch_skip_manifest(self.repo_id)
            mv = manifest.get("manifest_version")
            items = manifest.get("items")
            if not isinstance(mv, str) or not isinstance(items, list):
                self._warn("fail-open: malformed skip manifest payload; running all specs")
                return
            self.manifest_version = mv
            self.skip_items = [
                item
                for item in items
                if isinstance(item, dict)
                and item.get("enforcement_mode") == "skip"
                and (str(item.get("suite") or "").strip() or DEFAULT_SUITE) == self.suite
            ]
        except Exception as exc:
            self._warn(f"fail-open: skip manifest fetch failed ({exc}); running all specs")

    def record_attachment(
        self,
        nodeid: str,
        *,
        name: str,
        file_path: str | None = None,
        body: str | bytes | None = None,
        filename: str | None = None,
        content_type: str | None = None,
    ) -> None:
        clean_name = name.strip() or "attachment"
        if file_path:
            mime = resolve_uploadable_content_type(content_type, file_path)
            if not mime:
                return
            cand = _AttachmentCandidate(
                name=clean_name,
                content_type=mime,
                filename=filename.strip() if filename else os.path.basename(file_path),
                file_path=file_path,
            )
            bucket = self.pending_attachments.setdefault(nodeid, [])
            if not any(existing.file_path == file_path for existing in bucket):
                bucket.append(cand)
            return

        if body is not None:
            hint = filename.strip() if filename else clean_name
            mime = resolve_uploadable_content_type(content_type, hint)
            if not mime:
                return
            raw_bytes = body.encode("utf-8") if isinstance(body, str) else bytes(body)
            if not raw_bytes:
                return
            cand = _AttachmentCandidate(
                name=clean_name,
                content_type=mime,
                filename=(
                    filename.strip()
                    if filename
                    else default_filename_for_artifact(clean_name, mime)
                ),
                data=raw_bytes,
            )
            self.pending_attachments.setdefault(nodeid, []).append(cand)

    def _matches_skip_manifest(
        self, file_path: str, describe_hierarchy: list[str], test_title: str
    ) -> bool:
        if not self.skip_items:
            return False
        norm_file = normalize_relative_path(file_path)
        clean_desc = [seg.strip() for seg in describe_hierarchy if seg.strip()]
        clean_title = test_title.strip()
        canon = canonical_name_from_parts(clean_desc, clean_title)
        for item in self.skip_items:
            item_file = normalize_relative_path(str(item.get("file_path") or ""))
            if item_file != norm_file:
                continue
            raw_item_title = str(item.get("test_title") or "").strip()
            if raw_item_title:
                item_desc = [str(d).strip() for d in (item.get("describe_hierarchy") or []) if str(d).strip()]
                if raw_item_title != clean_title or item_desc != clean_desc:
                    continue
            else:
                item_desc, item_title = resolve_manifest_identity(item)
                if canonical_name_from_parts(item_desc, item_title) != canon:
                    continue
            item_variant = str(item.get("variant_key") or "").strip()
            if item_variant in ("", "*") or (self.variant and item_variant == self.variant):
                return True
        return False

    @pytest.hookimpl(trylast=True)
    def pytest_collection_modifyitems(
        self,
        session: pytest.Session,
        config: pytest.Config,
        items: list[pytest.Item],
    ) -> None:
        if not self.skip_items:
            return

        rootdir = getattr(config, "rootpath", None) or getattr(config, "rootdir", None)
        kept: list[pytest.Item] = []
        deselected: list[pytest.Item] = []

        for item in items:
            file_path, hierarchy, title = extract_pytest_identity(item, rootdir)
            if self._matches_skip_manifest(file_path, hierarchy, title):
                deselected.append(item)
                key = (file_path, tuple(hierarchy), title, self.variant)
                if key not in self._deselected_keys:
                    self._deselected_keys.add(key)
                    self.deselected_observations.append(
                        {
                            "suite": self.suite,
                            "file_path": file_path,
                            "describe_hierarchy": hierarchy,
                            "test_title": title,
                            "variant": self.variant,
                            "raw_outcome": "skipped_by_manifest",
                            "duration_ms": 0,
                            "retry_count": 0,
                            "diagnostic_context": {
                                "runner": "pytest",
                                "pytest_version": pytest.__version__,
                                "python_version": platform.python_version(),
                                "nodeid": item.nodeid,
                            },
                        }
                    )
            else:
                kept.append(item)

        if deselected:
            items[:] = kept
            config.hook.pytest_deselected(items=deselected)

    def pytest_collectreport(self, report: pytest.CollectReport) -> None:
        if report.failed:
            msg = strip_ansi(str(getattr(report, "longreprtext", "") or "")).strip()
            first = msg.splitlines()[0] if msg else f"Collection failed for {report.nodeid}"
            err: dict[str, str] = {"message": first}
            if msg:
                err["stack"] = msg
            self.run_errors.append(err)

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_makereport(self, item: pytest.Item, call: pytest.CallInfo[Any]) -> Any:
        outcome = yield
        rep = outcome.get_result()

        rootdir = getattr(self.config, "rootpath", None) or getattr(self.config, "rootdir", None)
        file_path, hierarchy, title = extract_pytest_identity(item, rootdir)
        markers = sorted({m.name for m in item.iter_markers()})

        if self._is_xdist_worker:
            # Forward structured identity and attachment references over xdist report user_properties
            # so the controller aggregates all worker outcomes and uploads into one ingest call.
            props = getattr(rep, "user_properties", None)
            if isinstance(props, list):
                props.append(
                    (
                        _XDIST_IDENTITY_PROP,
                        {
                            "file_path": file_path,
                            "describe_hierarchy": hierarchy,
                            "test_title": title,
                            "markers": markers,
                        },
                    )
                )
                if call.when == "teardown":
                    cands = self.pending_attachments.pop(item.nodeid, [])
                    if cands:
                        serialized: list[dict[str, Any]] = []
                        for c in cands:
                            if c.file_path:
                                serialized.append(
                                    {
                                        "name": c.name,
                                        "content_type": c.content_type,
                                        "filename": c.filename,
                                        "file_path": c.file_path,
                                    }
                                )
                            elif (
                                c.data is not None
                                and len(c.data) <= _XDIST_MAX_INLINE_ATTACHMENT_BYTES
                            ):
                                serialized.append(
                                    {
                                        "name": c.name,
                                        "content_type": c.content_type,
                                        "filename": c.filename,
                                        "data": c.data,
                                    }
                                )
                        if serialized:
                            props.append((_XDIST_ATTACHMENTS_PROP, serialized))
            return

        self._record_report(
            rep=rep,
            call=call,
            file_path=file_path,
            hierarchy=hierarchy,
            title=title,
            markers=markers,
        )

    def pytest_runtest_logreport(self, report: Any) -> None:
        """Consumes forwarded worker TestReports on pytest-xdist controllers."""
        if self._is_xdist_worker or not hasattr(report, "node"):
            return

        rootdir = getattr(self.config, "rootpath", None) or getattr(self.config, "rootdir", None)
        file_path = ""
        hierarchy: list[str] = []
        title = ""
        markers: list[str] = []

        for prop_key, prop_val in getattr(report, "user_properties", None) or []:
            if prop_key == _XDIST_IDENTITY_PROP and isinstance(prop_val, dict):
                file_path = str(prop_val.get("file_path") or "")
                hierarchy = [str(d) for d in (prop_val.get("describe_hierarchy") or [])]
                title = str(prop_val.get("test_title") or "")
                markers = [str(m) for m in (prop_val.get("markers") or [])]
            elif prop_key == _XDIST_ATTACHMENTS_PROP and isinstance(prop_val, list):
                bucket = self.pending_attachments.setdefault(report.nodeid, [])
                for raw_att in prop_val:
                    if not isinstance(raw_att, dict):
                        continue
                    name = str(raw_att.get("name") or "attachment")
                    ctype = str(raw_att.get("content_type") or "")
                    fname = str(raw_att.get("filename") or "")
                    fpath = raw_att.get("file_path")
                    data = raw_att.get("data")
                    if isinstance(fpath, str) and fpath:
                        if not any(existing.file_path == fpath for existing in bucket):
                            bucket.append(
                                _AttachmentCandidate(
                                    name=name,
                                    content_type=ctype,
                                    filename=fname,
                                    file_path=fpath,
                                )
                            )
                    elif isinstance(data, (bytes, bytearray)) and data:
                        bucket.append(
                            _AttachmentCandidate(
                                name=name,
                                content_type=ctype,
                                filename=fname,
                                data=bytes(data),
                            )
                        )

        if not file_path or not title:
            f_p, h_p, t_p = parse_identity_from_nodeid(
                getattr(report, "nodeid", ""),
                getattr(report, "fspath", None),
                rootdir,
            )
            file_path = file_path or f_p
            hierarchy = hierarchy or h_p
            title = title or t_p

        self._record_report(
            rep=report,
            call=None,
            file_path=file_path,
            hierarchy=hierarchy,
            title=title,
            markers=markers,
        )

    def _record_report(
        self,
        *,
        rep: Any,
        call: Any | None,
        file_path: str,
        hierarchy: list[str],
        title: str,
        markers: list[str],
    ) -> None:
        when = str(getattr(rep, "when", getattr(call, "when", "")) or "")
        entry = self.tracked.get(rep.nodeid)
        if entry is None:
            entry = _TrackedTest(
                nodeid=rep.nodeid,
                suite=self.suite,
                file_path=file_path,
                describe_hierarchy=hierarchy,
                test_title=title,
                variant=self.variant,
                markers=markers,
            )
            self.tracked[rep.nodeid] = entry

        if getattr(rep, "duration", 0) and rep.duration > 0:
            entry.duration_ms += int(round(rep.duration * 1000))

        # Handle retries (e.g. pytest-rerunfailures emits outcome="rerun").
        rep_outcome = str(getattr(rep, "outcome", "")).lower()
        if rep_outcome == "rerun":
            entry.attempts += 1
            entry.had_failure = True
            return

        if when == "setup":
            if rep.failed:
                entry.attempts += 1
                entry.had_failure = True
                err_type, err_msg, stack = extract_error_details(rep, call)
                entry.outcome = (
                    "timed_out" if is_timeout_failure(err_type, err_msg, stack) else "failed"
                )
                entry.error_type = err_type
                entry.error_message = err_msg
                entry.stack_trace = stack
            elif rep.skipped:
                entry.outcome = "skipped"
        elif when == "call":
            entry.attempts += 1
            if rep.failed:
                entry.had_failure = True
                err_type, err_msg, stack = extract_error_details(rep, call)
                entry.outcome = (
                    "timed_out" if is_timeout_failure(err_type, err_msg, stack) else "failed"
                )
                entry.error_type = err_type
                entry.error_message = err_msg
                entry.stack_trace = stack
            elif rep.skipped:
                # xfail produces skipped + wasxfail; treat expected failure as skipped/non-failing.
                entry.outcome = "skipped"
            elif rep.passed:
                entry.outcome = "flaky" if entry.had_failure or entry.attempts > 1 else "passed"
        elif when == "teardown" and rep.failed:
            err_type, err_msg, stack = extract_error_details(rep, call)
            if not is_failure_outcome(entry.outcome):
                entry.had_failure = True
                entry.outcome = (
                    "timed_out" if is_timeout_failure(err_type, err_msg, stack) else "failed"
                )
                entry.error_type = err_type
                entry.error_message = err_msg
                entry.stack_trace = stack
            else:
                # Preserve secondary teardown errors alongside an earlier call/setup failure so
                # a quarantined call failure can never mask a new cleanup error.
                run_err: dict[str, str] = {
                    "message": f"teardown error in {entry.nodeid}: {err_msg or 'teardown failed'}"
                }
                if stack:
                    run_err["stack"] = stack
                self.run_errors.append(run_err)

    def pytest_sessionfinish(self, session: pytest.Session, exitstatus: int | pytest.ExitCode) -> None:
        if self._is_xdist_worker:
            workeroutput = getattr(self.config, "workeroutput", None)
            if isinstance(workeroutput, dict) and self.deselected_observations:
                workeroutput["quarantine_deselected"] = self.deselected_observations
            return
        if self.client is None:
            return

        upload_all = self.upload_artifacts_for == "all" or self.run_type == "diagnose"
        observations: list[dict[str, Any]] = []
        upload_jobs: list[tuple[dict[str, Any], _AttachmentCandidate]] = []

        for entry in self.tracked.values():
            obs: dict[str, Any] = {
                "suite": entry.suite,
                "file_path": entry.file_path,
                "describe_hierarchy": entry.describe_hierarchy,
                "test_title": entry.test_title,
                "variant": entry.variant,
                "raw_outcome": entry.outcome,
                "duration_ms": entry.duration_ms,
                "retry_count": max(0, entry.attempts - 1),
                "diagnostic_context": {
                    "runner": "pytest",
                    "pytest_version": pytest.__version__,
                    "python_version": platform.python_version(),
                    "nodeid": entry.nodeid,
                    **({"markers": entry.markers} if entry.markers else {}),
                },
            }
            if entry.error_type:
                obs["error_type"] = entry.error_type
            if entry.error_message:
                obs["error_message"] = entry.error_message
            if entry.stack_trace:
                obs["stack_trace"] = entry.stack_trace

            candidates = self.pending_attachments.get(entry.nodeid, [])
            if candidates and (upload_all or is_failure_outcome(entry.outcome)):
                for cand in candidates:
                    upload_jobs.append((obs, cand))

            observations.append(obs)

        observations.extend(self.deselected_observations)

        if not observations and not self.run_errors:
            return

        uploaded_count, failed_upload_count = self._upload_artifacts_fail_open(upload_jobs)

        payload: dict[str, Any] = {
            "repo_id": self.repo_id,
            "run_type": self.run_type,
            "observations": observations,
        }
        github_run_id = os.environ.get("GITHUB_RUN_ID", "").strip()
        if github_run_id:
            payload["github_run_id"] = github_run_id
        branch = (
            os.environ.get("QUARANTINE_BRANCH")
            or os.environ.get("GITHUB_HEAD_REF")
            or os.environ.get("GITHUB_REF_NAME")
            or ""
        ).strip()
        if branch:
            payload["branch"] = branch
        commit_sha = (
            os.environ.get("QUARANTINE_COMMIT_SHA") or os.environ.get("GITHUB_SHA") or ""
        ).strip()
        if commit_sha:
            payload["commit_sha"] = commit_sha
        pr_number = _resolve_pr_number()
        if pr_number is not None:
            payload["pr_number"] = pr_number
        if self.manifest_version:
            payload["manifest_version"] = self.manifest_version
        rerun_job_id = os.environ.get("QUARANTINE_RERUN_JOB_ID", "").strip()
        if rerun_job_id:
            payload["rerun_job_id"] = rerun_job_id
        rerun_exec_key = os.environ.get("QUARANTINE_RERUN_EXECUTION_KEY", "").strip()
        if rerun_exec_key:
            payload["rerun_execution_key"] = rerun_exec_key
        if self.run_errors:
            payload["run_errors"] = self.run_errors

        try:
            resp = self.client.ingest_run(payload)
            verdict = resp.get("ci_verdict")
            if verdict not in ("pass", "fail") or not isinstance(resp.get("results"), list):
                self._warn(
                    "fail-open: malformed ingest response missing valid ci_verdict; "
                    "preserving native Pytest exit code"
                )
                return

            use_colors = bool(sys.stdout.isatty()) and not os.environ.get("NO_COLOR")
            self.summary_text = format_ingest_summary(
                resp,
                colors=use_colors,
                uploaded_artifacts_count=uploaded_count,
                failed_artifacts_count=failed_upload_count,
            )

            # Obey authoritative server ci_verdict (Invariant #6) without masking interrupts,
            # internal/usage errors, or non-test failures (such as pytest-cov --cov-fail-under).
            current = int(session.exitstatus)
            failed_obs_count = sum(
                1 for o in observations if is_failure_outcome(str(o.get("raw_outcome", "")))
            )
            session_testsfailed = getattr(session, "testsfailed", None)
            if verdict == "pass":
                if current == int(pytest.ExitCode.TESTS_FAILED):
                    unexplained_failure = (
                        failed_obs_count == 0
                        or len(self.run_errors) > 0
                        or (
                            isinstance(session_testsfailed, int)
                            and session_testsfailed > failed_obs_count
                        )
                    )
                    if unexplained_failure:
                        self._warn(
                            "preserving native TESTS_FAILED exit code: failure is not solely "
                            "explained by evaluated test observations (e.g. coverage or plugin gate)"
                        )
                    else:
                        session.exitstatus = pytest.ExitCode.OK
                elif (
                    current == int(pytest.ExitCode.NO_TESTS_COLLECTED)
                    and len(self.deselected_observations) > 0
                ):
                    session.exitstatus = pytest.ExitCode.OK
            elif verdict == "fail":
                if current == int(pytest.ExitCode.OK):
                    session.exitstatus = pytest.ExitCode.TESTS_FAILED
        except Exception as exc:
            # Strict CI fail-open guarantee (Invariant #11).
            self._warn(f"fail-open: ingestion failed ({exc}); preserving native Pytest exit code")

    def pytest_terminal_summary(
        self, terminalreporter: Any, exitstatus: int, config: pytest.Config
    ) -> None:
        if self.summary_text:
            terminalreporter.write(self.summary_text)

    def _upload_artifacts_fail_open(
        self, jobs: list[tuple[dict[str, Any], _AttachmentCandidate]]
    ) -> tuple[int, int]:
        if not jobs or self.client is None:
            return 0, 0

        total_budget_seconds = (
            self.upload_total_budget_seconds
            if self.upload_total_budget_seconds > 0
            else max(DEFAULT_ARTIFACT_UPLOAD_TIMEOUT_SECONDS, 20.0)
        )
        deadline = time.monotonic() + total_budget_seconds
        state_lock = threading.Lock()
        uploaded = 0
        failed = 0
        circuit_broken = False
        circuit_reason = ""
        consecutive_transport_errors = 0
        abort_event = threading.Event()
        work_q: queue.Queue[tuple[dict[str, Any], _AttachmentCandidate]] = queue.Queue()
        for job in jobs:
            work_q.put(job)

        def _trip_circuit(reason: str) -> None:
            nonlocal circuit_broken, circuit_reason
            if not circuit_broken:
                circuit_broken = True
                circuit_reason = reason
                abort_event.set()

        def _worker() -> None:
            nonlocal uploaded, failed, consecutive_transport_errors
            assert self.client is not None
            while not abort_event.is_set():
                try:
                    obs, cand = work_q.get_nowait()
                except queue.Empty:
                    return
                try:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        with state_lock:
                            _trip_circuit(
                                f"total upload budget ({int(total_budget_seconds * 1000)}ms) exceeded"
                            )
                            failed += 1
                        return
                    bounded_timeout = max(0.05, remaining)
                    if cand.file_path:
                        res = self.client.upload_local_artifact(
                            repo_id=self.repo_id,
                            name=cand.name,
                            file_path=cand.file_path,
                            filename=cand.filename,
                            content_type=cand.content_type,
                            max_size_bytes=DEFAULT_MAX_ARTIFACT_SIZE_BYTES,
                            timeout_seconds=bounded_timeout,
                        )
                    else:
                        assert cand.data is not None
                        res = self.client.upload_memory_artifact(
                            repo_id=self.repo_id,
                            name=cand.name,
                            filename=cand.filename,
                            content_type=cand.content_type,
                            data=cand.data,
                            max_size_bytes=DEFAULT_MAX_ARTIFACT_SIZE_BYTES,
                            timeout_seconds=bounded_timeout,
                        )
                    with state_lock:
                        consecutive_transport_errors = 0
                        obs.setdefault("artifacts", []).append(
                            {
                                "artifact_id": res["artifact_id"],
                                "name": res["name"],
                                "filename": res["filename"],
                                "content_type": res["content_type"],
                                "size_bytes": res["size_bytes"],
                            }
                        )
                        uploaded += 1
                except QuarantineAPIError as err:
                    with state_lock:
                        failed += 1
                        if err.status in (503, 401, 403):
                            _trip_circuit(
                                f"{err.code} (HTTP {err.status})"
                                if err.code
                                else f"HTTP {err.status}"
                            )
                        else:
                            self._warn(
                                f"artifact upload skipped (fail-open) for {cand.name}: {err}"
                            )
                except Exception as exc:
                    with state_lock:
                        failed += 1
                        consecutive_transport_errors += 1
                        if consecutive_transport_errors >= 2 or isinstance(exc, TimeoutError):
                            _trip_circuit(str(exc) or "upload timed out")
                        else:
                            self._warn(
                                f"artifact upload skipped (fail-open) for {cand.name}: {exc}"
                            )

        # Use daemon threads so expired/aborted uploads can NEVER block Python interpreter exit.
        workers = [
            threading.Thread(target=_worker, name=f"qp-upload-{i}", daemon=True)
            for i in range(min(DEFAULT_ARTIFACT_CONCURRENCY, len(jobs)))
        ]
        for t in workers:
            t.start()
        for t in workers:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            t.join(timeout=remaining)

        if any(t.is_alive() for t in workers) or time.monotonic() >= deadline or abort_event.is_set():
            with state_lock:
                if not circuit_broken and (any(t.is_alive() for t in workers) or time.monotonic() >= deadline):
                    _trip_circuit(
                        f"total upload budget ({int(total_budget_seconds * 1000)}ms) exceeded"
                    )
            self.client.close_active_connections()
            # Drain unstarted items from queue so failed count is accurate.
            while True:
                try:
                    work_q.get_nowait()
                    with state_lock:
                        failed += 1
                except queue.Empty:
                    break
            # Give daemon threads a brief moment to observe closed sockets cleanly.
            for t in workers:
                if t.is_alive():
                    t.join(timeout=0.05)

        if circuit_broken:
            self._warn(
                f"artifact uploads aborted early (fail-open: {circuit_reason}); "
                "continuing with run ingestion"
            )
        return uploaded, failed


def _opt_or_env(config: pytest.Config, opt_name: str, env_name: str) -> str:
    val = config.getoption(opt_name)
    if val:
        return str(val).strip()
    return os.environ.get(env_name, "").strip()


def _env_truthy(env_name: str) -> bool:
    return os.environ.get(env_name, "").strip().lower() in ("1", "true", "yes")


def _resolve_run_type(raw: str) -> str:
    val = raw.strip().lower()
    if val in ("quarantine_rerun", "burn_in", "diagnose"):
        return val
    return "ci"


def _resolve_timeout_seconds(cli_ms: int | None) -> float:
    raw_ms = cli_ms
    if raw_ms is None:
        env_val = os.environ.get("QUARANTINE_TIMEOUT_MS", "").strip()
        if _STRICT_DIGITS_RE.match(env_val):
            raw_ms = int(env_val)
    if raw_ms is not None and raw_ms > 0:
        return raw_ms / 1000.0
    return DEFAULT_API_TIMEOUT_SECONDS


def _is_skip_manifest_bypassed(cli_disabled: bool, run_type: str) -> bool:
    if cli_disabled:
        return True
    raw_skip = os.environ.get("QUARANTINE_SKIP_MANIFEST", "").strip().lower()
    if raw_skip in ("false", "0", "no"):
        return True
    return run_type in ("quarantine_rerun", "burn_in", "diagnose")


def _parse_positive_int32(raw: str) -> int | None:
    trimmed = raw.strip()
    if not _STRICT_DIGITS_RE.match(trimmed):
        return None
    val = int(trimmed)
    if val <= 0 or val > _MAX_INT32:
        return None
    return val


def _resolve_pr_number() -> int | None:
    env_pr = _parse_positive_int32(os.environ.get("QUARANTINE_PR_NUMBER", ""))
    if env_pr is not None:
        return env_pr
    m = _PR_REF_RE.match(os.environ.get("GITHUB_REF", "").strip())
    if m:
        return _parse_positive_int32(m.group(1))
    return None
