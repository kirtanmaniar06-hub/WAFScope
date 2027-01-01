"""WAFScope | Combined Log importer | Parse access logs into partial previews."""

from collections import Counter
from datetime import datetime
from pathlib import Path
import re

from ..sanitizer import sanitize_target
from ..validator import METHODS
from . import MAX_BYTES, MAX_ROWS, ImportedRecord, ImportPreview, build_preview

# Standard NGINX/Apache Combined Log Format:
# host ident user [time] "METHOD TARGET PROTO" status bytes "referer" "user-agent"
_COMBINED_LOG = re.compile(
    r'^\S+ \S+ \S+ \[(?P<date>[^\]]+)\] "(?P<method>[A-Z]+) (?P<target>\S+) HTTP/\d\.\d" '
    r'(?P<status>\d{3}) (?:\d+|-) "(?:[^"\\]|\\.)*" "(?:[^"\\]|\\.)*"\s*$'
)


def valid_timestamp(value: str) -> bool:
    # Combined logs use English month abbreviations regardless of the host locale.
    months = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
    if not re.fullmatch(r"[0-9]{2}/[A-Za-z]{3}/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4}", value):
        return False
    try:
        month = months.index(value[3:6]) + 1
        datetime.strptime(value[:3] + str(month) + value[6:], "%d/%m/%Y:%H:%M:%S %z")
    except ValueError:
        return False
    return True


def import_access_log(path: str | Path) -> ImportPreview:
    """Parse a Combined Access Log file without inventing bodies, headers or labels."""
    file_path = Path(path)
    if file_path.stat().st_size > MAX_BYTES:
        raise ValueError("access log exceeds 32 MiB limit")
    try:
        lines = [
            line
            for line in file_path.read_bytes().decode("utf-8").splitlines()
            if line.strip()
        ]
    except UnicodeDecodeError as exc:
        raise ValueError("invalid UTF-8 encoding in access log") from exc
    if not lines:
        raise ValueError("access log is empty")
    if len(lines) > MAX_ROWS:
        raise ValueError(f"access log exceeds {MAX_ROWS} line limit")

    candidates: list[ImportedRecord] = []
    reasons: Counter[str] = Counter()
    for idx, line in enumerate(lines, 1):
        match = _COMBINED_LOG.match(line)
        if not match:
            reasons["malformed_log_line"] += 1
            continue
        if not valid_timestamp(match.group("date")):
            reasons["invalid_timestamp"] += 1
            continue
        method = match.group("method")
        if method not in METHODS:
            reasons["unsupported_method"] += 1
            continue
        try:
            clean_path, path_redacted = sanitize_target(match.group("target"))
        except ValueError as exc:
            reason = str(exc)
            reasons[reason if reason.isidentifier() else "unsafe_target"] += 1
            continue
        notes = ("missing_request_headers", "missing_request_body") if method in {"POST", "PUT", "PATCH", "DELETE"} else ("missing_request_headers",)
        candidates.append(
            ImportedRecord(
                id=f"LOG-{idx:05d}",
                method=method,
                path=clean_path,
                headers={},
                body="",
                completeness="partial",
                source="access-log-import-v1",
                label=None,
                expected=None,
                sanitized_fields=tuple(path_redacted),
                original_status=int(match.group("status")),
                notes=notes,
            )
        )
    return build_preview("access-log", candidates, len(lines), reasons)
