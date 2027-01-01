-- WAFScope | Storage | Version 1. Apply once inside a transaction.
CREATE TABLE datasets (
    dataset_id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    content_hash TEXT NOT NULL CHECK(length(content_hash)=64),
    record_count INTEGER NOT NULL CHECK(record_count>0),
    source TEXT NOT NULL,
    created_at TEXT NOT NULL,
    manifest TEXT NOT NULL CHECK(json_valid(manifest)),
    UNIQUE(name,version)
) STRICT;

CREATE TABLE test_cases (
    dataset_id INTEGER NOT NULL REFERENCES datasets,
    case_id TEXT NOT NULL,
    label TEXT NOT NULL CHECK(label IN ('benign','security')),
    category TEXT NOT NULL,
    operation TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    headers TEXT NOT NULL CHECK(json_valid(headers)),
    body TEXT NOT NULL,
    expected TEXT NOT NULL CHECK((label='benign' AND expected='allowed') OR
                                  (label='security' AND expected='blocked')),
    source TEXT NOT NULL,
    split TEXT NOT NULL CHECK(split IN ('tuning','evaluation')),
    completeness TEXT NOT NULL CHECK(completeness='complete'),
    group_id TEXT,
    PRIMARY KEY(dataset_id,case_id)
) STRICT;

CREATE TRIGGER case_capacity BEFORE INSERT ON test_cases
WHEN (SELECT count(*) FROM test_cases WHERE dataset_id=NEW.dataset_id)
     >= (SELECT record_count FROM datasets WHERE dataset_id=NEW.dataset_id)
BEGIN SELECT RAISE(ABORT,'dataset already populated'); END;

CREATE TABLE configurations (
    config_id INTEGER PRIMARY KEY,
    prior_id INTEGER REFERENCES configurations,
    level INTEGER NOT NULL CHECK(level BETWEEN 1 AND 4),
    threshold INTEGER NOT NULL CHECK(threshold>0),
    engine TEXT NOT NULL,
    crs TEXT NOT NULL,
    exclusions TEXT NOT NULL CHECK(json_valid(exclusions)),
    rendered_hash TEXT NOT NULL CHECK(length(rendered_hash)=64),
    config_hash TEXT NOT NULL CHECK(length(config_hash)=64),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
) STRICT;

CREATE TABLE runs (
    run_id INTEGER PRIMARY KEY,
    dataset_id INTEGER NOT NULL REFERENCES datasets,
    config_id INTEGER NOT NULL REFERENCES configurations,
    image_digest TEXT,
    effective_settings TEXT CHECK(json_valid(effective_settings)),
    started_at TEXT,
    ended_at TEXT,
    status TEXT NOT NULL CHECK(status IN ('pending','running','completed','incomplete','failed','cancelled')),
    attempted INTEGER NOT NULL DEFAULT 0 CHECK(attempted>=0),
    completed INTEGER NOT NULL DEFAULT 0 CHECK(completed BETWEEN 0 AND attempted),
    error TEXT,
    UNIQUE(run_id,dataset_id)
) STRICT;
CREATE UNIQUE INDEX one_active ON runs(status) WHERE status='running';

CREATE TABLE results (
    result_id INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL,
    dataset_id INTEGER NOT NULL,
    case_id TEXT NOT NULL,
    attempt INTEGER NOT NULL DEFAULT 1 CHECK(attempt>0),
    marker TEXT NOT NULL UNIQUE,
    http_status INTEGER CHECK(http_status BETWEEN 100 AND 599),
    upstream_status INTEGER CHECK(upstream_status BETWEEN 100 AND 599),
    outcome TEXT NOT NULL CHECK(outcome IN ('allowed','blocked','shop-denied','invalid')),
    classification TEXT CHECK(classification IN ('TP','TN','FP','FN','invalid','application-review')),
    latency_ms REAL CHECK(latency_ms>=0),
    audit_ref TEXT,
    evidence_status TEXT NOT NULL CHECK(evidence_status IN ('verified','missing','inconsistent')),
    error TEXT,
    FOREIGN KEY(run_id,dataset_id) REFERENCES runs(run_id,dataset_id),
    FOREIGN KEY(dataset_id,case_id) REFERENCES test_cases(dataset_id,case_id),
    UNIQUE(run_id,case_id)
) STRICT;

CREATE TABLE rule_matches (
    match_id INTEGER PRIMARY KEY,
    result_id INTEGER NOT NULL REFERENCES results,
    rule_id TEXT NOT NULL,
    phase INTEGER,
    role TEXT NOT NULL CHECK(role IN ('detection','evaluation','control')),
    message TEXT,
    severity TEXT,
    field TEXT
) STRICT;
CREATE INDEX by_rule ON rule_matches(rule_id,result_id);
CREATE INDEX by_result ON rule_matches(result_id);

CREATE TABLE run_metrics (
    run_id INTEGER PRIMARY KEY REFERENCES runs,
    tp INTEGER NOT NULL CHECK(tp>=0),
    tn INTEGER NOT NULL CHECK(tn>=0),
    fp INTEGER NOT NULL CHECK(fp>=0),
    fn INTEGER NOT NULL CHECK(fn>=0),
    invalid INTEGER NOT NULL CHECK(invalid>=0),
    detection_rate REAL CHECK(detection_rate BETWEEN 0 AND 1),
    false_positive_rate REAL CHECK(false_positive_rate BETWEEN 0 AND 1),
    evidence_completeness REAL CHECK(evidence_completeness BETWEEN 0 AND 1),
    latency_summary TEXT CHECK(json_valid(latency_summary))
) STRICT;

CREATE TABLE latency_runs (
    latency_id INTEGER PRIMARY KEY,
    dataset_id INTEGER NOT NULL REFERENCES datasets,
    config_id INTEGER NOT NULL REFERENCES configurations,
    warmup INTEGER NOT NULL CHECK(warmup>=0),
    repetitions INTEGER NOT NULL CHECK(repetitions>0),
    valid_pairs INTEGER NOT NULL CHECK(valid_pairs>=0),
    excluded_pairs INTEGER NOT NULL CHECK(excluded_pairs>=0),
    summary TEXT NOT NULL CHECK(json_valid(summary)),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
) STRICT;
