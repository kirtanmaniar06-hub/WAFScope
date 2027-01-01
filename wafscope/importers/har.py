"""WAFScope | HAR importer | Parse, sanitize and preview browser HAR exports."""

from collections import Counter
from pathlib import Path
from urllib.parse import urlencode

from shop import LIMIT
from ..sanitizer import sanitize_form, sanitize_headers, sanitize_json, sanitize_target
from ..validator import METHODS, TYPES, strict_json
from . import MAX_BYTES, MAX_ROWS, ImportedRecord, ImportPreview, build_preview


def _extract_body(req: dict, headers: dict[str, str]) -> tuple[str, list[str]]:
    post = req.get("postData")
    if post is None:
        if req.get("bodySize", 0) not in (0, -1) or (
            req.get("method", "").upper() in {"POST", "PATCH", "PUT"}
            and req.get("bodySize") != 0
        ):
            raise ValueError("missing_request_body")
        return "", []
    if not isinstance(post, dict):
        raise ValueError("malformed_entry")
    mime = str(post.get("mimeType") or headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
    if not mime or mime not in TYPES:
        raise ValueError("unsupported_content_type")
    if post.get("encoding") or headers.get("Content-Type", mime) != mime:
        raise ValueError("unsupported_body_encoding_or_type")
    if "text" in post and isinstance(post["text"], str):
        raw_body = post["text"]
    elif "params" in post and isinstance(post["params"], list) and mime == "application/x-www-form-urlencoded":
        if any(not isinstance(p, dict) or "fileName" in p or "value" not in p for p in post["params"]):
            raise ValueError("incomplete_form")
        pairs = [
            (str(p.get("name", "")), str(p.get("value", "")))
            for p in post["params"]
            if isinstance(p, dict)
        ]
        raw_body = urlencode(pairs)
    else:
        raise ValueError("missing_request_body")
    if not raw_body and req.get("bodySize", 0) not in (0, -1):
        raise ValueError("missing_request_body")
    if len(raw_body.encode("utf-8")) > LIMIT:
        raise ValueError("oversized_body")
    if not raw_body:
        return "", []
    if mime == "application/json":
        cleaned, redacted = sanitize_json(raw_body)
    else:
        cleaned, redacted = sanitize_form(raw_body)
    headers["Content-Type"] = mime
    return cleaned, redacted


def import_har(path: str | Path) -> ImportPreview:
    """Parse and sanitize a local HAR file into an unlabelled preview."""
    file_path = Path(path)
    size = file_path.stat().st_size
    if size > MAX_BYTES:
        raise ValueError("HAR file exceeds 32 MiB limit")
    try:
        raw_text = file_path.read_bytes().decode("utf-8")
        payload = strict_json(raw_text)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("invalid HAR JSON or UTF-8 encoding") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("log"), dict):
        raise ValueError("missing HAR log object")
    entries = payload["log"].get("entries")
    if not isinstance(entries, list) or not entries:
        raise ValueError("HAR file contains no entries")
    if len(entries) > MAX_ROWS:
        raise ValueError(f"HAR file exceeds {MAX_ROWS} entry limit")

    candidates: list[ImportedRecord] = []
    reasons: Counter[str] = Counter()
    for idx, entry in enumerate(entries, 1):
        try:
            if not isinstance(entry, dict) or not isinstance(entry.get("request"), dict):
                raise ValueError("malformed_entry")
            req = entry["request"]
            response = entry.get("response")
            status = response.get("status") if isinstance(response, dict) else None
            if type(status) is not int or not 100 <= status <= 599:
                status = None
            method = str(req.get("method", "")).upper()
            if method not in METHODS:
                raise ValueError("unsupported_method")
            raw_url = req.get("url")
            clean_path, path_redacted = sanitize_target(raw_url)
            raw_headers = req.get("headers", [])
            if not isinstance(raw_headers, list):
                raise ValueError("malformed_entry")
            # Reject explicit unsupported Content-Type on requests carrying postData.
            declared_ct = next(
                (
                    str(h.get("value", "")).split(";", 1)[0].strip().lower()
                    for h in raw_headers
                    if isinstance(h, dict) and str(h.get("name", "")).lower() == "content-type"
                ),
                None,
            )
            if declared_ct and declared_ct not in TYPES and req.get("postData"):
                raise ValueError("unsupported_content_type")
            clean_headers, hdr_redacted = sanitize_headers(raw_headers)
            clean_body, body_redacted = _extract_body(req, clean_headers)
            redacted = tuple(sorted(set(path_redacted + hdr_redacted + body_redacted)))
            candidates.append(
                ImportedRecord(
                    id=f"HAR-{idx:05d}",
                    method=method,
                    path=clean_path,
                    headers=clean_headers,
                    body=clean_body,
                    completeness="complete",
                    source="har-import-v1",
                    label=None,
                    expected=None,
                    sanitized_fields=redacted,
                    original_status=status,
                )
            )
        except (UnicodeError, RecursionError):
            reasons["invalid_encoding_or_depth"] += 1
        except ValueError as exc:
            reason = str(exc)
            reasons[reason if reason.isidentifier() else "invalid_entry"] += 1

    return build_preview("har", candidates, len(entries), reasons)
