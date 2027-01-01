"""WAFScope | Models | Immutable inputs for a local evaluation."""

from dataclasses import dataclass, asdict


@dataclass(frozen=True, slots=True)
class Case:
    id: str
    label: str
    category: str
    operation: str
    method: str
    path: str
    headers: tuple[tuple[str, str], ...]
    body: str
    expected: str
    source: str
    split: str
    completeness: str
    group: str | None = None

    def as_dict(self):
        row = asdict(self)
        row["headers"] = dict(self.headers)
        if self.group is None:
            del row["group"]
        return row


@dataclass(frozen=True, slots=True)
class Configuration:
    level: int
    threshold: int
    engine: str
    crs: str
    rendered_hash: str
    exclusions: tuple[str, ...] = ()
