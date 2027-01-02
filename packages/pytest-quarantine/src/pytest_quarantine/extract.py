"""Identity, error extraction, and MIME allowlist helpers for Pytest Tier 1 observations."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

# Strips ECMA-48 CSI, OSC, and 2-byte ESC sequences.
_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_PY_EXCEPTION_RE = re.compile(r"^(?:E\s+)?([A-Za-z][A-Za-z0-9_]*(?:Error|Exception)|Failed)\s*:", re.M)

ALLOWED_ARTIFACT_MIME_TYPES = frozenset(
    {
        "application/zip",
        "image/png",
        "image/jpeg",
        "image/webp",
        "video/webm",
        "text/plain",
        "text/markdown",
        "application/json",
        "application/octet-stream",
    }
)

_EXT_TO_MIME: dict[str, str] = {
    ".zip": "application/zip",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".webm": "video/webm",
    ".txt": "text/plain",
    ".log": "text/plain",
    ".md": "text/markdown",
    ".json": "application/json",
}

_MIME_TO_DEFAULT_EXT: dict[str, str] = {
    "application/zip": ".zip",
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/webp": ".webp",
    "video/webm": ".webm",
    "text/plain": ".txt",
    "text/markdown": ".md",
    "application/json": ".json",
    "application/octet-stream": ".bin",
}


def strip_ansi(text: str) -> str:
    if "\x1b" not in text:
        return text
    return _ANSI_ESCAPE_RE.sub("", text)


def normalize_relative_path(raw: str) -> str:
    out = raw.strip().replace("\\", "/")
    while out.startswith("./"):
        out = out[2:]
    while out.startswith("/"):
        out = out[1:]
    return out


def normalize_pytest_file_path(item_path: str | os.PathLike[str], rootdir: str | os.PathLike[str] | None) -> str:
    raw = str(item_path).strip()
    if not raw:
        return ""
    if rootdir:
        try:
            rel = os.path.relpath(os.path.abspath(raw), os.path.abspath(str(rootdir)))
            if rel and not rel.startswith("..") and not os.path.isabs(rel):
                return normalize_relative_path(rel)
        except ValueError:
            pass
    return normalize_relative_path(raw)


def canonical_name_from_parts(describe_hierarchy: list[str], test_title: str) -> str:
    parts = [seg.strip() for seg in describe_hierarchy if seg.strip()]
    title = test_title.strip()
    if title:
        parts.append(title)
    return " > ".join(parts)


def extract_pytest_identity(item: Any, rootdir: str | os.PathLike[str] | None) -> tuple[str, list[str], str]:
    """Extracts (normalized_file_path, describe_hierarchy, test_title) from a pytest.Item.

    Walks `item.listchain()` for Class / UnitTestCase ancestors so `unittest.TestCase`
    subclasses keep their class names and parametrized test titles containing `::`
    (e.g., `test_parse[a::b]`) never split ambiguously.
    """
    item_path = getattr(item, "path", None) or getattr(item, "fspath", "")
    file_path = normalize_pytest_file_path(item_path, rootdir)
    if not file_path:
        nodeid = str(getattr(item, "nodeid", "")).strip()
        if "::" in nodeid:
            file_path = normalize_relative_path(nodeid.split("::", 1)[0])

    pytest_class_type: type[Any] | None = None
    try:
        import pytest as _pytest  # noqa: PLC0415

        pytest_class_type = getattr(_pytest, "Class", None)
    except Exception:
        pytest_class_type = None

    hierarchy: list[str] = []
    listchain = getattr(item, "listchain", None)
    if callable(listchain):
        for node in listchain():
            cls_name = node.__class__.__name__
            is_class_node = cls_name in ("Class", "UnitTestCase") or (
                pytest_class_type is not None and isinstance(node, pytest_class_type)
            )
            if is_class_node:
                name = str(getattr(node, "name", "")).strip()
                if name:
                    hierarchy.append(name)

    test_title = str(getattr(item, "name", "")).strip()
    return file_path, hierarchy, test_title


def parse_identity_from_nodeid(
    nodeid: str,
    fspath: str | os.PathLike[str] | None = None,
    rootdir: str | os.PathLike[str] | None = None,
) -> tuple[str, list[str], str]:
    """Fallback identity extractor from a forwarded TestReport (e.g. pytest-xdist worker report)."""
    raw_nodeid = str(nodeid or "").strip()
    # Split nodeid outside parametrized [...] brackets so `test_parse[a::b]` stays intact.
    bracket_idx = raw_nodeid.find("[")
    head = raw_nodeid[:bracket_idx] if bracket_idx >= 0 else raw_nodeid
    tail = raw_nodeid[bracket_idx:] if bracket_idx >= 0 else ""

    parts = head.split("::") if head else []
    file_part = parts[0] if parts else ""
    file_path = normalize_pytest_file_path(fspath, rootdir) if fspath else ""
    if not file_path:
        file_path = normalize_relative_path(file_part)

    if len(parts) <= 1:
        return file_path, [], (raw_nodeid or file_path)
    hierarchy = [seg.strip() for seg in parts[1:-1] if seg.strip()]
    test_title = f"{parts[-1].strip()}{tail}"
    return file_path, hierarchy, test_title


def resolve_manifest_identity(item: dict[str, Any]) -> tuple[list[str], str]:
    title = str(item.get("test_title") or "").strip()
    if title:
        raw_desc = item.get("describe_hierarchy") or []
        desc = [str(d).strip() for d in raw_desc if str(d).strip()]
        return desc, title
    canonical = str(item.get("canonical_name") or "").strip()
    parts = [p.strip() for p in canonical.split(" > ") if p.strip()]
    if not parts:
        return [], ""
    if len(parts) == 1:
        return [], parts[0]
    return parts[:-1], parts[-1]


def extract_error_details(report: Any, call: Any | None = None) -> tuple[str, str, str]:
    """Extracts (error_type, error_message, stack_trace) from a pytest TestReport + CallInfo."""
    error_type = ""
    error_message = ""
    stack_trace = ""

    excinfo = getattr(call, "excinfo", None) if call is not None else None
    if excinfo is not None:
        typename = getattr(excinfo, "typename", "")
        if isinstance(typename, str) and typename.strip():
            error_type = typename.strip()
        val = getattr(excinfo, "value", None)
        if val is not None:
            error_message = strip_ansi(str(val)).strip()

    longrepr_text = str(getattr(report, "longreprtext", "") or "").strip()
    if longrepr_text:
        stack_trace = strip_ansi(longrepr_text)

    longrepr = getattr(report, "longrepr", None)
    if not error_message and longrepr is not None:
        reprcrash = getattr(longrepr, "reprcrash", None)
        if reprcrash is not None and getattr(reprcrash, "message", None):
            error_message = strip_ansi(str(reprcrash.message)).strip()
        elif isinstance(longrepr, tuple) and len(longrepr) >= 3:
            error_message = strip_ansi(str(longrepr[2])).strip()
        elif stack_trace:
            lines = [ln.strip() for ln in stack_trace.splitlines() if ln.strip()]
            if lines:
                error_message = lines[-1]

    if not error_type:
        m = _PY_EXCEPTION_RE.search(error_message) or _PY_EXCEPTION_RE.search(stack_trace)
        if m:
            error_type = m.group(1)

    if error_type and error_message and not error_message.startswith(f"{error_type}:"):
        error_message = f"{error_type}: {error_message}"

    return error_type, error_message, stack_trace


def is_failure_outcome(outcome: str) -> bool:
    return outcome in ("failed", "timed_out", "interrupted")


def is_timeout_failure(error_type: str, error_message: str, stack_trace: str) -> bool:
    if error_type.lower() in ("timeouterror", "failed") and "timeout" in error_message.lower():
        return True
    combined = f"{error_message}\n{stack_trace}".lower()
    return (
        "failed: timeout >" in combined
        or "timeout exceeded" in combined
        or "timeouterror:" in combined
    )


def resolve_uploadable_content_type(
    raw_content_type: str | None, file_path_or_name: str
) -> str | None:
    """Validates safe allowlisted artifact MIME types (rejects HTML, SVG, JS)."""
    base_mime = (raw_content_type or "").split(";", 1)[0].strip().lower()
    if base_mime:
        return base_mime if base_mime in ALLOWED_ARTIFACT_MIME_TYPES else None
    ext = Path(file_path_or_name).suffix.lower()
    inferred = _EXT_TO_MIME.get(ext)
    if inferred and inferred in ALLOWED_ARTIFACT_MIME_TYPES:
        return inferred
    return None


def default_filename_for_artifact(name: str, content_type: str) -> str:
    safe_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", name.strip()).lstrip("._") or "artifact"
    if Path(safe_stem).suffix:
        return safe_stem
    return f"{safe_stem}{_MIME_TO_DEFAULT_EXT.get(content_type, '.bin')}"
