"""Muted [QUARANTINED] terminal summary formatter driven strictly by server ingest response."""

from __future__ import annotations

from typing import Any

from .extract import strip_ansi

_ANSI = {
    "reset": "\x1b[0m",
    "dim": "\x1b[2m",
    "bold": "\x1b[1m",
    "red": "\x1b[31m",
    "green": "\x1b[32m",
    "yellow": "\x1b[33m",
    "cyan": "\x1b[36m",
}


def format_ingest_summary(
    resp: dict[str, Any],
    *,
    colors: bool = False,
    uploaded_artifacts_count: int = 0,
    failed_artifacts_count: int = 0,
) -> str:
    def paint(code: str, text: str) -> str:
        return f"{code}{text}{_ANSI['reset']}" if colors else text

    blocking: list[dict[str, Any]] = []
    drift: list[dict[str, Any]] = []
    quarantined_known: list[dict[str, Any]] = []
    skipped_by_manifest: list[dict[str, Any]] = []

    for item in resp.get("results") or []:
        eff = item.get("effective_outcome")
        if eff in ("UNQUARANTINED_FAILURE", "REGRESSION_ESCALATED_FAILURE"):
            blocking.append(item)
        elif eff == "QUARANTINED_DRIFT":
            drift.append(item)
        elif eff == "QUARANTINED_KNOWN":
            quarantined_known.append(item)
        elif eff == "SKIPPED_BY_MANIFEST":
            skipped_by_manifest.append(item)

    summary = resp.get("summary") or {}
    verdict = resp.get("ci_verdict", "fail")
    verdict_label = (
        paint(_ANSI["bold"] + _ANSI["green"], "PASS")
        if verdict == "pass"
        else paint(_ANSI["bold"] + _ANSI["red"], "FAIL")
    )

    lines: list[str] = [""]
    lines.append(
        f"{paint(_ANSI['bold'], 'Quarantine Guard (Pytest)')} [{verdict_label}] "
        f"{resp.get('repo_github_full_name', '')} (run {resp.get('run_id', '')})"
    )
    blocking_count = int(summary.get("unquarantined_failures", 0)) + int(
        summary.get("regression_escalated_failures", 0)
    )
    lines.append(
        f"  total={summary.get('total', 0)} passed={summary.get('passed', 0)} "
        f"blocking={blocking_count} quarantined_masked={summary.get('quarantined_known', 0)} "
        f"drift={summary.get('quarantined_drift', 0)} "
        f"skipped_by_manifest={summary.get('skipped_by_manifest', 0)} "
        f"skipped={summary.get('skipped', 0)}"
    )

    if resp.get("shadow_mode"):
        shadow_verdict = resp.get("shadow_verdict")
        shadow_note = f" (would have been: {str(shadow_verdict).upper()})" if shadow_verdict else ""
        lines.append(
            paint(
                _ANSI["cyan"],
                f"  shadow mode active: native Pytest verdict preserved{shadow_note}",
            )
        )

    pending_approvals = int(resp.get("pending_approvals_count") or 0)
    if pending_approvals > 0:
        lines.append(
            paint(
                _ANSI["yellow"],
                f"  pending human approvals: {pending_approvals} proposal(s) awaiting review in /approvals",
            )
        )

    overrides = resp.get("policy_overrides_active") or {}
    non_default_keys = overrides.get("non_default_keys") or []
    if non_default_keys:
        rev = f" ({overrides['config_revision']})" if overrides.get("config_revision") else ""
        lines.append(
            paint(_ANSI["cyan"], f"  policy overrides active{rev}: {', '.join(non_default_keys)}")
        )

    if uploaded_artifacts_count > 0:
        failed_note = (
            f" ({failed_artifacts_count} failed to upload, fail-open)"
            if failed_artifacts_count > 0
            else ""
        )
        lines.append(paint(_ANSI["dim"], f"  artifacts uploaded: {uploaded_artifacts_count}{failed_note}"))

    run_errors = resp.get("run_errors") or []
    if blocking or run_errors:
        lines.append(paint(_ANSI["bold"] + _ANSI["red"], "  Blocking Failures:"))
        for item in blocking:
            tag = (
                "[ESCALATED]"
                if item.get("effective_outcome") == "REGRESSION_ESCALATED_FAILURE"
                else "[FAIL]"
            )
            lines.append(
                f"    {paint(_ANSI['red'], tag)} {_format_spec_label(item)} ({item.get('file_path', '')})"
            )
        for err in run_errors:
            first_line = strip_ansi(str(err.get("message", ""))).strip().splitlines()
            msg = first_line[0] if first_line else "Pytest runner error"
            lines.append(f"    {paint(_ANSI['red'], '[RUN ERROR]')} {msg}")

    if drift:
        lines.append(
            paint(_ANSI["bold"] + _ANSI["yellow"], "  Quarantined Drift Warnings (new failure signature):")
        )
        for item in drift:
            lines.append(
                f"    {paint(_ANSI['yellow'], '[DRIFT]')} {_format_spec_label(item)} ({item.get('file_path', '')})"
            )

    if quarantined_known:
        lines.append(
            paint(
                _ANSI["dim"],
                f"  Muted Quarantined Failures (soft_fail — {len(quarantined_known)} masked):",
            )
        )
        for item in quarantined_known:
            lines.append(
                paint(
                    _ANSI["dim"],
                    f"    [QUARANTINED] {_format_spec_label(item)} ({item.get('file_path', '')}) — known flake masked",
                )
            )

    if skipped_by_manifest:
        mv = f" (manifest {resp['manifest_version']})" if resp.get("manifest_version") else ""
        lines.append(
            paint(
                _ANSI["dim"],
                f"  Skipped by Server Manifest{mv}: {len(skipped_by_manifest)} spec(s) excluded at collection time",
            )
        )
        for item in skipped_by_manifest:
            lines.append(
                paint(
                    _ANSI["dim"],
                    f"    [SKIPPED] {_format_spec_label(item)} ({item.get('file_path', '')})",
                )
            )

    lines.append("")
    return "\n".join(lines)


def _format_spec_label(item: dict[str, Any]) -> str:
    canon = str(item.get("canonical_name", ""))
    variant = str(item.get("variant_key", "")).strip()
    return f"{canon} [{variant}]" if variant else canon
