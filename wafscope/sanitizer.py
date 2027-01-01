"""WAFScope | Sanitizer | Remove sensitive headers, keys and external hosts."""

import json
import re
from typing import Any, Iterable
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

from .validator import SECRET_KEYS, TYPES, strict_json

ALLOW_HEADERS = {"Accept", "Accept-Language", "Content-Type"}
REDIRECT_KEYS = {"redirect", "redirect_uri", "next", "return_url"}
EXTRA_SECRET_KEYS = {
    "auth",
    "csrftoken",
    "xsrftoken",
    "idtoken",
    "sid",
    "jwt",
    "passphrase",
    "address",
    "fullname",
    "firstname",
    "lastname",
    "dateofbirth",
    "dob",
    "creditcard",
    "emailaddress",
    "bearer",
    "proxyauthorization",
    "setcookie",
    "xapikey",
    "xauthtoken",
    "xcsrftoken",
    "xsessionid",
    "ssn",
    "email",
    "phone",
    "phonenumber",
}
ALL_SECRET_KEYS = SECRET_KEYS | EXTRA_SECRET_KEYS
_EXTERNAL_URL = re.compile(r"^(?:[a-z][a-z0-9+.-]*:|[/\\]{2})", re.I)


def _normalize_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def is_sensitive_key(key: str) -> bool:
    for part in re.split(r"[.\[\]]", key):
        if _normalize_key(part) in ALL_SECRET_KEYS or _normalize_key(part).endswith(
            ("token", "password", "secret", "apikey", "sessionid")
        ):
            return True
    return False


def _is_external_redirect(key: str, value: Any) -> bool:
    return (
        isinstance(value, str)
        and key.lower() in REDIRECT_KEYS
        and bool(_EXTERNAL_URL.match(value.strip()))
    )


def sanitize_headers(raw_headers: Iterable[dict[str, Any]] | dict[str, Any]) -> tuple[dict[str, str], list[str]]:
    """Keep only allowlisted non-sensitive headers and record redacted names."""
    items: list[tuple[str, str]] = []
    if isinstance(raw_headers, dict):
        items = [(str(k), str(v)) for k, v in raw_headers.items()]
    else:
        for entry in raw_headers:
            if isinstance(entry, dict) and "name" in entry and "value" in entry:
                items.append((str(entry["name"]), str(entry["value"])))

    seen = set()
    clean: dict[str, str] = {}
    redacted: list[str] = []
    for key, value in items:
        lower = key.lower().strip()
        if is_sensitive_key(lower):
            redacted.append(lower)
            continue
        name = key.strip().title()
        if name not in ALLOW_HEADERS:
            continue
        if name in seen:
            raise ValueError("duplicate_header")
        seen.add(name)
        val = value.strip()
        if name == "Content-Type":
            val = val.split(";", 1)[0].strip().lower()
            if val not in TYPES:
                continue
        if not re.fullmatch(r"[ -~]{1,256}", val):
            continue
        clean[name] = val
    return clean, sorted(set(redacted))


def sanitize_query(query: str) -> tuple[str, list[str]]:
    """Remove sensitive query parameters and external redirect values."""
    if not query:
        return "", []
    if re.search(r"%(?![0-9A-Fa-f]{2})", query):
        raise ValueError("invalid_percent_encoding")
    kept: list[tuple[str, str]] = []
    redacted: list[str] = []
    for key, val in parse_qsl(query, keep_blank_values=True, max_num_fields=1024, errors="strict"):
        # Never persist ambiguous names that require more than one decoding pass.
        if re.search(r"%[a-fA-F0-9]{2}", key):
            raise ValueError("ambiguous_encoded_key")
        if is_sensitive_key(key) or _is_external_redirect(key, val):
            redacted.append(key.lower())
            continue
        kept.append((key, val))
    return urlencode(kept, doseq=True), sorted(set(redacted))


def sanitize_target(raw_url: str) -> tuple[str, list[str]]:
    """Strip scheme/host/port/fragment and sanitize query parameters to origin-form."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("empty_target")
    if (raw_url.startswith("//") or "\\" in raw_url
            or re.search(r"[\x00-\x1f\x7f]|%(?![a-fA-F0-9]{2})", raw_url)):
        raise ValueError("unsafe_target")
    parts = urlsplit(raw_url)
    if not parts.scheme and not raw_url.startswith("/"):
        raise ValueError("unsafe_target")
    if any(c.isspace() for c in parts.netloc):
        raise ValueError("invalid_host")
    try:
        _ = parts.port
    except ValueError:
        raise ValueError("invalid_port") from None
    if parts.scheme and (parts.scheme.lower() not in ("http", "https") or not parts.hostname):
        raise ValueError("unsafe_target")
    raw_path = parts.path or "/"
    if not raw_path.startswith("/"):
        raw_path = "/" + raw_path
    if raw_path.startswith("//") or "\\" in raw_path:
        raise ValueError("unsafe_target")
    # Percent-encode non-ASCII and spaces while preserving existing valid %XX escapes.
    safe_path = quote(raw_path, safe="/-._~!$&'()*+,;=:@%")
    if len(safe_path) > 8192 or re.search(r"[\x00-\x1f\x7f]", raw_path):
        raise ValueError("unsafe_target")
    clean_query, redacted = sanitize_query(parts.query)
    target = f"{safe_path}?{clean_query}" if clean_query else safe_path
    if len(target) > 8192:
        raise ValueError("oversized_target")
    return target, redacted


def _scrub_json(value: Any, redacted: list[str], depth: int = 0) -> Any:
    if depth > 64:
        raise ValueError("json_too_deep")
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            if is_sensitive_key(key) or _is_external_redirect(key, item):
                redacted.append(key.lower())
                continue
            cleaned[key] = _scrub_json(item, redacted, depth + 1)
        return cleaned
    if isinstance(value, list):
        return [_scrub_json(item, redacted, depth + 1) for item in value]
    return value


def sanitize_json(raw_body: str) -> tuple[str, list[str]]:
    """Drop sensitive keys and external redirects recursively from a JSON body."""
    data = strict_json(raw_body)
    redacted: list[str] = []
    cleaned = _scrub_json(data, redacted)
    return json.dumps(cleaned, ensure_ascii=False, separators=(",", ":")), sorted(set(redacted))


def sanitize_form(raw_body: str) -> tuple[str, list[str]]:
    """Remove sensitive fields and external redirects from a form-urlencoded body."""
    clean, redacted = sanitize_query(raw_body)
    return clean, redacted
