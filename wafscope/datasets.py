"""WAFScope | JSONL | Freeze reviewed cases and verify dataset manifests."""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path

from .models import Case
from .validator import strict_json, validate_case

MAX_BYTES = 32 * 1024 * 1024
MAX_ROWS = 10000


def canonical(value):
    return json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )


def fingerprint(value):
    return sha256(canonical(value).encode()).hexdigest()


@dataclass(frozen=True)
class Dataset:
    cases: tuple[Case, ...]
    warnings: tuple[str, ...]

    @property
    def content_hash(self):
        return fingerprint([case.as_dict() for case in self.cases])

    def summary(self):
        return dict(
            schema_version=1,
            content_hash=self.content_hash,
            record_count=len(self.cases),
            categories=dict(Counter(c.category for c in self.cases)),
            splits=dict(Counter(c.split for c in self.cases)),
        )

    def manifest(self, name, version, source, license_id):
        metadata = dict(
            name=name,
            version=version,
            source=source,
            license=license_id,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        return self.summary() | metadata

    def verify(self, manifest):
        metadata = {"name", "version", "source", "license", "created_at"}
        summary = self.summary()
        if not isinstance(manifest, dict) or set(manifest) != summary.keys() | metadata:
            raise ValueError("invalid manifest fields")
        for key, value in summary.items():
            if canonical(manifest[key]) != canonical(value):
                raise ValueError(f"manifest mismatch: {key}")
        for key in metadata:
            value = manifest[key]
            if not isinstance(value, str) or not value.strip() or len(value) > 512:
                raise ValueError(f"invalid manifest {key}")
        if datetime.fromisoformat(manifest["created_at"]).tzinfo is None:
            raise ValueError("manifest timestamp needs a time zone")


def freeze(records):
    cases = {}
    requests = {}
    groups = {}
    warnings = []
    for line, row in enumerate(records, 1):
        if line > MAX_ROWS:
            raise ValueError("too many cases")
        try:
            case = validate_case(row)
        except ValueError as exc:
            raise ValueError(f"line {line}: {exc}") from None
        if case.id in cases:
            raise ValueError(f"line {line}: duplicate ID")
        if case.group and groups.setdefault(case.group, case.split) != case.split:
            raise ValueError(f"line {line}: group crosses splits")
        cases[case.id] = case
    for case in sorted(cases.values(), key=lambda c: c.id):
        key = fingerprint([case.method, case.path, case.headers, case.body])
        if key in requests:
            prior = requests[key]
            if prior.split != case.split or prior.label != case.label:
                raise ValueError(f"case {case.id}: conflicting split or label")
            warnings.append(f"duplicate request: {prior.id} and {case.id}")
        else:
            requests[key] = case
    if not cases:
        raise ValueError("empty dataset")
    return Dataset(tuple(cases[k] for k in sorted(cases)), tuple(sorted(warnings)))


def _rows(path):
    size = 0
    with Path(path).open("rb") as stream:
        for number in range(1, MAX_ROWS + 2):
            raw = stream.readline(MAX_BYTES - size + 1)
            if not raw:
                return
            size += len(raw)
            if size > MAX_BYTES:
                raise ValueError("dataset exceeds 32 MiB")
            try:
                yield strict_json(raw.decode("utf-8"))
            except ValueError:
                raise ValueError(f"line {number}: invalid UTF-8 or JSON") from None


def load_dataset(path, manifest=None):
    dataset = freeze(_rows(path))
    if manifest is not None:
        dataset.verify(manifest)
    return dataset
