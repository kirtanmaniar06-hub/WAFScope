"""WAFScope | Importers | Shared preview, validation and registration helpers."""

from collections import Counter
from dataclasses import asdict, dataclass
import re
from typing import Iterable

from ..database import save_dataset
from ..datasets import MAX_BYTES, MAX_ROWS, fingerprint, freeze
from ..validator import OPERATIONS, SECURITY


@dataclass(frozen=True)
class ImportedRecord:
    id: str
    method: str
    path: str
    headers: dict[str, str]
    body: str
    completeness: str
    source: str
    label: str | None = None
    expected: str | None = None
    sanitized_fields: tuple[str, ...] = ()
    original_status: int | None = None
    notes: tuple[str, ...] = ()

    @property
    def was_sanitized(self) -> bool:
        return bool(self.sanitized_fields)


@dataclass(frozen=True)
class ImportPreview:
    source_format: str
    total_input: int
    accepted: int
    rejected: int
    duplicates: int
    sanitized: int
    unlabelled: int
    partial: int
    rejection_reasons: dict[str, int]
    records: tuple[ImportedRecord, ...]

    def summary(self) -> dict:
        return {
            "source_format": self.source_format,
            "total_input": self.total_input,
            "accepted": self.accepted,
            "rejected": self.rejected,
            "duplicates": self.duplicates,
            "sanitized": self.sanitized,
            "unlabelled": self.unlabelled,
            "partial": self.partial,
            "rejection_reasons": dict(sorted(self.rejection_reasons.items())),
        }


def build_preview(
    source_format: str,
    candidates: Iterable[ImportedRecord],
    total_input: int,
    rejection_reasons: Counter[str],
) -> ImportPreview:
    """Deduplicate sanitized candidate records and build an import summary."""
    seen: set[str] = set()
    kept: list[ImportedRecord] = []
    duplicates = 0
    for rec in candidates:
        key = fingerprint([rec.method, rec.path, sorted(rec.headers.items()), rec.body])
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        kept.append(rec)
    sanitized = sum(1 for r in kept if r.was_sanitized)
    unlabelled = sum(1 for r in kept if r.label is None)
    partial = sum(1 for r in kept if r.completeness != "complete")
    return ImportPreview(
        source_format=source_format,
        total_input=total_input,
        accepted=len(kept),
        rejected=sum(rejection_reasons.values()),
        duplicates=duplicates,
        sanitized=sanitized,
        unlabelled=unlabelled,
        partial=partial,
        rejection_reasons=dict(sorted(rejection_reasons.items())),
        records=tuple(kept),
    )


def register_import(
    db,
    preview: ImportPreview,
    *,
    name: str,
    version: str,
    confirmed: bool = False,
    label: str | None = None,
    category: str | None = None,
    operation: str = "browsing",
    split: str = "tuning",
    reconstruct_get: bool = False,
    provenance: str | None = None,
    license_id: str = "NOASSERTION",
):
    """Register a confirmed preview into SQLite without overwriting existing versions."""
    if not confirmed:
        raise ValueError("explicit confirmation is required before registering an import")
    if not preview.records:
        raise ValueError("cannot register an empty import preview")
    if label not in {"benign", "security"}:
        raise ValueError("explicit label ('benign' or 'security') is required; imports are never auto-labelled")
    if split not in {"tuning", "evaluation"}:
        raise ValueError("split must be 'tuning' or 'evaluation'")
    if name in ("default", "wafscope-shop"):
        raise ValueError("Reserved dataset name")
    if label == "security" and not category:
        raise ValueError("Reviewed security imports require an explicit category")
    if label == "security":
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}", provenance or ""):
            raise ValueError("Supply a reviewed fixture reference with --provenance")
        if license_id.strip().upper() in {"", "NOASSERTION", "NONE"}:
            raise ValueError("Supply the approved fixture license with --license")
    elif provenance is not None:
        raise ValueError("Fixture provenance applies only to reviewed security labels")
    if reconstruct_get and (preview.source_format != "access-log" or label != "benign"):
        raise ValueError("GET reconstruction requires a benign Combined Log")
    expected = "allowed" if label == "benign" else "blocked"
    chosen_category = category or operation
    if chosen_category not in (OPERATIONS if label == "benign" else SECURITY):
        raise ValueError(f"unsupported category for label '{label}': {chosen_category}")
    if operation not in OPERATIONS:
        raise ValueError(f"unsupported operation: {operation}")

    rows = []
    for rec in preview.records:
        if reconstruct_get:
            if rec.method != "GET" or rec.body or rec.headers:
                raise ValueError("Only GET-only logs can be reconstructed. Separate other methods first.")
        elif rec.completeness != "complete":
            raise ValueError(f"record {rec.id} is incomplete/partial and cannot be registered as a complete case")
        source_id = "reconstructed-log-get-v1" if reconstruct_get else rec.source
        if provenance:
            source_id = f"reviewed-har-{provenance}"
        rows.append(
            {
                "id": rec.id,
                "label": label,
                "category": chosen_category,
                "operation": operation,
                "method": rec.method,
                "path": rec.path,
                "headers": rec.headers,
                "body": rec.body,
                "expected": expected,
                "source": source_id,
                "split": split,
                "completeness": "complete",
            }
        )
    dataset = freeze(rows)
    source = "imported-access-log-get" if reconstruct_get else f"imported-{preview.source_format}"
    manifest = dataset.manifest(name, version, source, license_id)
    did = save_dataset(db, dataset, manifest)
    return did, manifest


__all__ = [
    "MAX_BYTES",
    "MAX_ROWS",
    "ImportedRecord",
    "ImportPreview",
    "build_preview",
    "register_import",
]
