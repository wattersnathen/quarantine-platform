"""Stdlib-only HTTPS/redirect-hardened API & presigned artifact client (Invariants #6, #11, #23)."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

DEFAULT_API_TIMEOUT_SECONDS = 3.0
DEFAULT_ARTIFACT_UPLOAD_TIMEOUT_SECONDS = 15.0
DEFAULT_MAX_ARTIFACT_SIZE_BYTES = 50 * 1024 * 1024  # 50 MiB
_MAX_JSON_RESPONSE_BYTES = 4 * 1024 * 1024  # 4 MiB
_MAX_ERROR_BODY_BYTES = 64 * 1024  # 64 KiB


class QuarantineAPIError(Exception):
    """Structured error raised on non-2xx API responses or blocked redirects."""

    def __init__(self, status: int, message: str, code: str | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


def is_loopback_host(hostname: str) -> bool:
    h = hostname.strip().lower().strip("[]")
    return h in ("localhost", "127.0.0.1", "::1")


def validate_endpoint_url(
    raw_url: str,
    allow_insecure_loopback: bool = False,
    *,
    allow_query: bool = False,
) -> str:
    """Enforces HTTPS transport security before attaching Bearer secrets or uploading artifacts.

    Plain http:// is allowed ONLY for loopback hosts when allow_insecure_loopback=True
    (Invariant #23 / CWE-319). Embedded credentials and fragments are always rejected;
    query strings are rejected on base API URLs (allowed only for presigned upload URLs).
    """
    trimmed = raw_url.strip()
    if not trimmed:
        raise ValueError("URL is required")

    parsed = urllib.parse.urlsplit(trimmed)
    if not parsed.netloc or not parsed.hostname:
        raise ValueError("URL must include a host")
    try:
        _ = parsed.port
    except ValueError as err:
        raise ValueError("URL contains an invalid port") from err
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL must not contain embedded credentials")
    if parsed.fragment:
        raise ValueError("URL must not contain a fragment")
    if not allow_query and parsed.query:
        raise ValueError("Base API URL must not contain query parameters")

    scheme = parsed.scheme.lower()
    if scheme == "https":
        return trimmed
    if scheme == "http" and allow_insecure_loopback and is_loopback_host(parsed.hostname):
        return trimmed

    raise ValueError(
        f"Refusing non-HTTPS URL ({scheme}://{parsed.netloc}); "
        "enable allow_insecure_loopback only for localhost/127.0.0.1 tests"
    )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strictly blocks all HTTP 3xx redirects so secrets never leak cross-origin (Invariant #23)."""

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        raise QuarantineAPIError(code, f"Refusing HTTP redirect ({code})")


def _read_bounded_regular_file(file_path: str, max_size_bytes: int) -> bytes:
    """Reads a regular file safely: rejects symlinks (lstat + O_NOFOLLOW) and caps memory."""
    lst = os.lstat(file_path)
    if not stat.S_ISREG(lst.st_mode):
        raise ValueError(
            f"Artifact path is not a regular file (symlinks rejected): {os.path.basename(file_path)}"
        )
    if lst.st_size <= 0 or lst.st_size > max_size_bytes:
        raise ValueError(
            f"Artifact size {lst.st_size} bytes is outside allowed bounds (1..{max_size_bytes})"
        )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(file_path, flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError("Artifact descriptor is not a regular file")
        if fst.st_size <= 0 or fst.st_size > max_size_bytes:
            raise ValueError(
                f"Artifact size {fst.st_size} bytes is outside allowed bounds (1..{max_size_bytes})"
            )
        chunks: list[bytes] = []
        total = 0
        chunk_size = min(64 * 1024, max_size_bytes)
        with os.fdopen(fd, "rb") as fh:
            fd = -1  # Ownership transferred to file object.
            while True:
                chunk = fh.read(chunk_size)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_size_bytes:
                    raise ValueError(
                        f"Artifact exceeded max size of {max_size_bytes} bytes while reading"
                    )
                chunks.append(chunk)
        if total == 0:
            raise ValueError("Artifact file is empty")
        return b"".join(chunks)
    finally:
        if fd >= 0:
            os.close(fd)


class QuarantineAPIClient:
    """Pure-stdlib HTTP client for Quarantine Platform Tier 1 endpoints."""

    def __init__(
        self,
        api_url: str,
        api_key: str,
        *,
        timeout_seconds: float = DEFAULT_API_TIMEOUT_SECONDS,
        artifact_upload_timeout_seconds: float = DEFAULT_ARTIFACT_UPLOAD_TIMEOUT_SECONDS,
        allow_insecure_loopback: bool = False,
    ) -> None:
        validated = validate_endpoint_url(api_url, allow_insecure_loopback)
        self.base_url = validated.rstrip("/")
        self.api_key = api_key.strip()
        if not self.api_key:
            raise ValueError("api_key is required")
        self.timeout_seconds = (
            timeout_seconds if timeout_seconds > 0 else DEFAULT_API_TIMEOUT_SECONDS
        )
        self.artifact_upload_timeout_seconds = (
            artifact_upload_timeout_seconds
            if artifact_upload_timeout_seconds > 0
            else DEFAULT_ARTIFACT_UPLOAD_TIMEOUT_SECONDS
        )
        self.allow_insecure_loopback = allow_insecure_loopback
        # Disable ambient HTTP proxies for loopback tests and block redirects globally.
        handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
        if allow_insecure_loopback and is_loopback_host(
            urllib.parse.urlsplit(self.base_url).hostname or ""
        ):
            handlers.append(urllib.request.ProxyHandler({}))
        self._opener = urllib.request.build_opener(*handlers)
        self._active_lock = threading.Lock()
        self._active_responses: set[Any] = set()

    def close_active_connections(self) -> None:
        """Actively closes any in-flight HTTP response/socket handles on fail-open abort."""
        with self._active_lock:
            active = list(self._active_responses)
            self._active_responses.clear()
        for resp in active:
            try:
                resp.close()
            except Exception:
                pass

    def _track_response(self, resp: Any) -> None:
        with self._active_lock:
            self._active_responses.add(resp)

    def _untrack_response(self, resp: Any) -> None:
        with self._active_lock:
            self._active_responses.discard(resp)

    def fetch_skip_manifest(self, repo_id: str) -> dict[str, Any]:
        encoded = urllib.parse.quote(repo_id.strip(), safe="")
        return self._request_json(
            "GET",
            f"/api/v1/repos/{encoded}/quarantine-manifest?mode=skip",
            None,
            self.timeout_seconds,
        )

    def presign_artifact_upload(
        self,
        payload: dict[str, Any],
        *,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        eff_timeout = (
            min(self.timeout_seconds, timeout_seconds)
            if timeout_seconds is not None and timeout_seconds > 0
            else self.timeout_seconds
        )
        return self._request_json(
            "POST",
            "/api/v1/artifacts/presign",
            payload,
            eff_timeout,
        )

    def upload_file_to_presigned_url(
        self,
        directive: dict[str, Any],
        file_bytes: bytes,
        *,
        timeout_seconds: float | None = None,
    ) -> None:
        method = str(directive.get("method", "")).upper()
        if method != "PUT":
            raise ValueError(f"Unsupported presigned upload method {method!r}")

        target_url = validate_endpoint_url(
            str(directive.get("url", "")),
            self.allow_insecure_loopback,
            allow_query=True,
        )
        headers: dict[str, str] = {}
        for k, v in (directive.get("headers") or {}).items():
            headers[str(k)] = str(v)
        if not any(k.lower() == "content-length" for k in headers):
            headers["Content-Length"] = str(len(file_bytes))

        eff_timeout = (
            min(self.artifact_upload_timeout_seconds, timeout_seconds)
            if timeout_seconds is not None and timeout_seconds > 0
            else self.artifact_upload_timeout_seconds
        )
        req = urllib.request.Request(target_url, data=file_bytes, headers=headers, method="PUT")
        deadline = time.monotonic() + eff_timeout
        try:
            with self._opener.open(req, timeout=eff_timeout) as resp:
                self._track_response(resp)
                try:
                    status = getattr(resp, "status", 200)
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Presigned artifact upload deadline exceeded")
                    if status < 200 or status >= 300:
                        raise QuarantineAPIError(
                            status, f"Presigned artifact upload failed (HTTP {status})"
                        )
                finally:
                    self._untrack_response(resp)
        except urllib.error.HTTPError as err:
            code = err.code
            err.close()
            # Never log raw upstream S3 XML error bodies (CWE-201 hygiene).
            raise QuarantineAPIError(
                code, f"Presigned artifact upload failed (HTTP {code})"
            ) from err

    def upload_local_artifact(
        self,
        *,
        repo_id: str,
        name: str,
        file_path: str,
        filename: str | None = None,
        content_type: str,
        max_size_bytes: int = DEFAULT_MAX_ARTIFACT_SIZE_BYTES,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        data = _read_bounded_regular_file(file_path, max_size_bytes)
        custom_name = os.path.basename(filename.strip()) if filename and filename.strip() else ""
        safe_filename = custom_name or os.path.basename(file_path) or f"{name}.bin"
        return self.upload_memory_artifact(
            repo_id=repo_id,
            name=name,
            filename=safe_filename,
            content_type=content_type,
            data=data,
            max_size_bytes=max_size_bytes,
            timeout_seconds=timeout_seconds,
        )

    def upload_memory_artifact(
        self,
        *,
        repo_id: str,
        name: str,
        filename: str,
        content_type: str,
        data: bytes,
        max_size_bytes: int = DEFAULT_MAX_ARTIFACT_SIZE_BYTES,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        if len(data) <= 0 or len(data) > max_size_bytes:
            raise ValueError(
                f"Artifact size {len(data)} bytes is outside allowed bounds (1..{max_size_bytes})"
            )
        safe_filename = os.path.basename(filename.strip()) or f"{name}.bin"
        sha256_hex = hashlib.sha256(data).hexdigest()
        deadline = (
            time.monotonic() + timeout_seconds
            if timeout_seconds is not None and timeout_seconds > 0
            else None
        )
        presigned = self.presign_artifact_upload(
            {
                "repo_id": repo_id,
                "name": name,
                "filename": safe_filename,
                "content_type": content_type,
                "size_bytes": len(data),
                "sha256_hex": sha256_hex,
            },
            timeout_seconds=timeout_seconds,
        )
        put_timeout = timeout_seconds
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Artifact upload deadline exceeded before PUT for {name}")
            put_timeout = remaining
        self.upload_file_to_presigned_url(
            presigned["upload"], data, timeout_seconds=put_timeout
        )
        return presigned

    def ingest_run(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request_json(
            "POST",
            "/api/v1/ingest/runs",
            payload,
            self.timeout_seconds,
        )

    def _request_json(
        self,
        method: str,
        endpoint_path: str,
        body: dict[str, Any] | None,
        timeout: float,
    ) -> dict[str, Any]:
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Accept": "application/json",
        }
        encoded: bytes | None = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            encoded = json.dumps(body).encode("utf-8")

        req = urllib.request.Request(
            f"{self.base_url}{endpoint_path}",
            data=encoded,
            headers=headers,
            method=method,
        )
        deadline = time.monotonic() + timeout
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                self._track_response(resp)
                try:
                    raw = _read_response_with_deadline(
                        resp, _MAX_JSON_RESPONSE_BYTES, deadline
                    )
                    parsed = json.loads(raw.decode("utf-8"))
                    if not isinstance(parsed, dict):
                        raise QuarantineAPIError(resp.status, "Malformed JSON object response")
                    return parsed
                finally:
                    self._untrack_response(resp)
        except urllib.error.HTTPError as err:
            status_code = err.code
            message = f"API {method} {endpoint_path} failed ({status_code})"
            code: str | None = None
            try:
                err_body = _read_response_with_deadline(
                    err, _MAX_ERROR_BODY_BYTES, deadline, truncate=True
                ).decode("utf-8", errors="replace")
                parsed_err = json.loads(err_body)
                if isinstance(parsed_err, dict):
                    if isinstance(parsed_err.get("error"), str) and parsed_err["error"]:
                        message = parsed_err["error"]
                    if isinstance(parsed_err.get("code"), str) and parsed_err["code"]:
                        code = parsed_err["code"]
            except Exception:
                pass
            finally:
                err.close()
            raise QuarantineAPIError(status_code, message, code) from err


def _set_response_socket_timeout(resp: Any, timeout: float) -> None:
    """Tightens the underlying socket timeout to the remaining monotonic deadline."""
    raw = getattr(resp, "fp", None)
    raw = getattr(raw, "raw", raw)
    sock = getattr(raw, "_sock", None)
    if sock is not None and hasattr(sock, "settimeout"):
        try:
            sock.settimeout(max(0.01, timeout))
        except Exception:
            pass


def _read_response_with_deadline(
    resp: Any,
    max_bytes: int,
    deadline: float,
    *,
    truncate: bool = False,
) -> bytes:
    """Reads an HTTP response in bounded chunks under one monotonic total deadline."""
    chunks: list[bytes] = []
    total = 0
    chunk_size = min(64 * 1024, max_bytes)
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            try:
                resp.close()
            except Exception:
                pass
            raise TimeoutError("API request deadline exceeded")
        _set_response_socket_timeout(resp, remaining)
        to_read = chunk_size
        if truncate:
            left = max_bytes - total
            if left <= 0:
                break
            to_read = min(to_read, left)
        # Prefer read1() so a single recv() returns immediately and the monotonic deadline is
        # re-evaluated on every trickling packet instead of buffering until chunk_size or EOF.
        read_fn = getattr(resp, "read1", resp.read)
        chunk = read_fn(to_read)
        if not chunk:
            break
        total += len(chunk)
        if not truncate and total > max_bytes:
            raise QuarantineAPIError(
                getattr(resp, "status", 502),
                f"API response exceeded {max_bytes} byte safety limit",
            )
        chunks.append(chunk)
    return b"".join(chunks)
