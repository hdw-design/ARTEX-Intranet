-- VulnKB M2.1: Nuclei templates metadata index
-- Source/version metadata
CREATE TABLE IF NOT EXISTS vuln_source (
    name           TEXT PRIMARY KEY,
    version        TEXT NOT NULL,
    source_hash    TEXT NOT NULL,
    imported_at    TEXT NOT NULL,
    metadata_json  TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS template_entry (
    template_id       TEXT PRIMARY KEY,
    name              TEXT NOT NULL,
    severity          TEXT,
    authors_json      TEXT NOT NULL DEFAULT '[]',
    description       TEXT,
    protocols_json    TEXT NOT NULL DEFAULT '[]',
    tags_json         TEXT NOT NULL DEFAULT '[]',
    cve_ids_json      TEXT NOT NULL DEFAULT '[]',
    cwe_ids_json      TEXT NOT NULL DEFAULT '[]',
    cvss_score        REAL,
    cvss_metrics      TEXT,
    epss_score        REAL,
    epss_percentile   REAL,
    references_json   TEXT NOT NULL DEFAULT '[]',
    cpes_json         TEXT NOT NULL DEFAULT '[]',
    metadata_json     TEXT NOT NULL DEFAULT '{}',
    signed            INTEGER NOT NULL DEFAULT 0,
    digest            TEXT,
    uses_flow         INTEGER NOT NULL DEFAULT 0,
    risky_tags_json   TEXT NOT NULL DEFAULT '[]',
    auto_tier         TEXT NOT NULL,
    execution_lane    TEXT NOT NULL,
    source_file       TEXT NOT NULL,
    source_hash       TEXT NOT NULL,
    size_bytes        INTEGER NOT NULL,
    imported_at       TEXT NOT NULL,
    source_name       TEXT NOT NULL REFERENCES vuln_source(name) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS template_protocol (
    template_id TEXT NOT NULL REFERENCES template_entry(template_id) ON DELETE CASCADE,
    protocol    TEXT NOT NULL,
    PRIMARY KEY (template_id, protocol)
);

CREATE TABLE IF NOT EXISTS template_tag (
    template_id TEXT NOT NULL REFERENCES template_entry(template_id) ON DELETE CASCADE,
    tag         TEXT NOT NULL,
    PRIMARY KEY (template_id, tag)
);

CREATE TABLE IF NOT EXISTS template_cve (
    template_id TEXT NOT NULL REFERENCES template_entry(template_id) ON DELETE CASCADE,
    cve_id      TEXT NOT NULL,
    PRIMARY KEY (template_id, cve_id)
);

CREATE INDEX IF NOT EXISTS idx_template_tier ON template_entry(auto_tier);
CREATE INDEX IF NOT EXISTS idx_template_severity ON template_entry(severity);
CREATE INDEX IF NOT EXISTS idx_template_tag_tag ON template_tag(tag);
CREATE INDEX IF NOT EXISTS idx_template_protocol_protocol ON template_protocol(protocol);
CREATE INDEX IF NOT EXISTS idx_template_cve_cve ON template_cve(cve_id);

-- ---------------------------------------------------------------------------
-- M2.2: NVD CVE / CPE ranges
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS vuln_entry (
    cve_id          TEXT PRIMARY KEY,
    title           TEXT,
    description     TEXT,
    cvss_score      REAL,
    cvss_severity   TEXT,
    cvss_metrics    TEXT,
    cwe_ids_json    TEXT NOT NULL DEFAULT '[]',
    refs_json       TEXT NOT NULL DEFAULT '[]',
    published       TEXT,
    last_modified   TEXT,
    vuln_status     TEXT,
    source_name     TEXT NOT NULL REFERENCES vuln_source(name) ON DELETE CASCADE,
    imported_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cpe_range (
    id                       INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id                   TEXT NOT NULL REFERENCES vuln_entry(cve_id) ON DELETE CASCADE,
    criteria                 TEXT NOT NULL,
    part                     TEXT,
    vendor                   TEXT,
    product                  TEXT,
    version                  TEXT,
    update_ver               TEXT,
    edition                  TEXT,
    language                 TEXT,
    sw_edition               TEXT,
    target_sw                TEXT,
    target_hw                TEXT,
    other                    TEXT,
    version_start_including  TEXT,
    version_start_excluding  TEXT,
    version_end_including    TEXT,
    version_end_excluding    TEXT,
    vulnerable               INTEGER NOT NULL DEFAULT 1,
    node_operator            TEXT,
    source_name              TEXT NOT NULL DEFAULT 'nvd'
);

CREATE INDEX IF NOT EXISTS idx_cpe_vendor_product ON cpe_range(vendor, product);
CREATE INDEX IF NOT EXISTS idx_cpe_product ON cpe_range(product);
CREATE INDEX IF NOT EXISTS idx_cpe_cve ON cpe_range(cve_id);
CREATE INDEX IF NOT EXISTS idx_vuln_severity ON vuln_entry(cvss_severity);

-- ---------------------------------------------------------------------------
-- M2.3: ExploitDB references (metadata only, no exploit code)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS exploit_ref (
    source_name      TEXT NOT NULL REFERENCES vuln_source(name) ON DELETE CASCADE,
    external_id      TEXT NOT NULL,
    title            TEXT,
    file_path        TEXT,
    date_published   TEXT,
    date_added       TEXT,
    date_updated     TEXT,
    author           TEXT,
    edb_type         TEXT,
    platform         TEXT,
    port             TEXT,
    edb_verified     INTEGER,
    codes_json       TEXT NOT NULL DEFAULT '[]',
    cve_ids_json     TEXT NOT NULL DEFAULT '[]',
    tags_json        TEXT NOT NULL DEFAULT '[]',
    source_url       TEXT,
    imported_at      TEXT NOT NULL,
    PRIMARY KEY (source_name, external_id)
);

CREATE TABLE IF NOT EXISTS exploit_cve (
    source_name  TEXT NOT NULL,
    external_id  TEXT NOT NULL,
    cve_id       TEXT NOT NULL,
    PRIMARY KEY (source_name, external_id, cve_id),
    FOREIGN KEY (source_name, external_id) REFERENCES exploit_ref(source_name, external_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_exploit_cve_cve ON exploit_cve(cve_id);

-- ---------------------------------------------------------------------------
-- M2.4: asset -> candidate vulnerability matches (generated by match_assets.py)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS asset_candidate (
    scan_id              TEXT NOT NULL,
    task_id              TEXT,
    service_key          TEXT NOT NULL,
    ip                   TEXT NOT NULL,
    port                 INTEGER,
    protocol             TEXT,
    service               TEXT,
    product              TEXT,
    version              TEXT,
    cpe                  TEXT,
    cve_id               TEXT NOT NULL,
    confidence           TEXT NOT NULL,
    reasons_json         TEXT NOT NULL DEFAULT '[]',
    nuclei_templates_json TEXT NOT NULL DEFAULT '[]',
    exploit_refs_json    TEXT NOT NULL DEFAULT '[]',
    stage                TEXT NOT NULL,
    status               TEXT NOT NULL DEFAULT 'candidate',
    created_at           TEXT NOT NULL,
    PRIMARY KEY (scan_id, service_key, cve_id)
);

CREATE INDEX IF NOT EXISTS idx_asset_candidate_cve ON asset_candidate(cve_id);
CREATE INDEX IF NOT EXISTS idx_asset_candidate_scan ON asset_candidate(scan_id);

-- ---------------------------------------------------------------------------
-- M3: Nuclei execution runs and observed results (raw JSONL stays on disk)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS nuclei_run (
    run_id          TEXT PRIMARY KEY,
    scan_id         TEXT,
    task_id         TEXT,
    plan_sha256     TEXT,
    mode            TEXT,
    status          TEXT NOT NULL,
    started_at      TEXT NOT NULL,
    finished_at     TEXT,
    summary_json    TEXT NOT NULL DEFAULT '{}',
    run_dir         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS nuclei_evidence (
    run_id                 TEXT NOT NULL REFERENCES nuclei_run(run_id) ON DELETE CASCADE,
    batch_id               TEXT NOT NULL,
    line_number            INTEGER NOT NULL,
    scan_id                TEXT,
    task_id                TEXT,
    template_id            TEXT,
    template_path          TEXT,
    name                   TEXT,
    severity               TEXT,
    result_type            TEXT,
    host                   TEXT,
    matched_at             TEXT,
    ip                     TEXT,
    port                   INTEGER,
    url                    TEXT,
    matcher_name           TEXT,
    extracted_results_json TEXT NOT NULL DEFAULT '[]',
    timestamp_raw          TEXT,
    has_request            INTEGER NOT NULL DEFAULT 0,
    has_response           INTEGER NOT NULL DEFAULT 0,
    request_sha256         TEXT,
    response_sha256        TEXT,
    raw_jsonl_path         TEXT NOT NULL,
    raw_line_sha256        TEXT NOT NULL,
    status                 TEXT NOT NULL DEFAULT 'observed_unverified',
    created_at             TEXT NOT NULL,
    PRIMARY KEY (run_id, batch_id, line_number)
);

CREATE INDEX IF NOT EXISTS idx_nuclei_evidence_template ON nuclei_evidence(template_id);
CREATE INDEX IF NOT EXISTS idx_nuclei_evidence_ip ON nuclei_evidence(ip);

-- ---------------------------------------------------------------------------
-- M4: red-team campaign state (deterministic, separate from upstream graph)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS campaign_host (
    campaign_id TEXT NOT NULL,
    ip          TEXT NOT NULL,
    hostname    TEXT,
    status      TEXT NOT NULL DEFAULT 'discovered',
    open_ports  INTEGER NOT NULL DEFAULT 0,
    candidate_count INTEGER NOT NULL DEFAULT 0,
    evidence_count INTEGER NOT NULL DEFAULT 0,
    updated_at  TEXT NOT NULL,
    data_json   TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (campaign_id, ip)
);

CREATE TABLE IF NOT EXISTS campaign_step (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_id   TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    phase         TEXT NOT NULL,
    action        TEXT NOT NULL,
    subject       TEXT,
    status        TEXT,
    detail_json   TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_campaign_step_campaign ON campaign_step(campaign_id, id);

CREATE TABLE IF NOT EXISTS campaign_scan (
    campaign_id TEXT NOT NULL,
    scan_id     TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    PRIMARY KEY (campaign_id, scan_id)
);

-- Generic evidence registry (P0-1 structured references; P1-2 adds the MCP
-- registration/redaction workflow on top of this table).
CREATE TABLE IF NOT EXISTS evidence (
    evidence_id        TEXT PRIMARY KEY,
    scan_id            TEXT,
    campaign_id        TEXT,
    host               TEXT NOT NULL,
    target             TEXT,
    port               INTEGER,
    protocol           TEXT,
    kind               TEXT NOT NULL,
    tool               TEXT,
    command_summary    TEXT,
    sha256             TEXT NOT NULL,
    transcript_excerpt TEXT,
    raw_path           TEXT,
    created_at         TEXT NOT NULL,
    source             TEXT NOT NULL DEFAULT 'agent',
    sensitivity        TEXT NOT NULL DEFAULT 'unclassified',
    redacted           INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_evidence_scan ON evidence(scan_id);
CREATE INDEX IF NOT EXISTS idx_evidence_host ON evidence(host);

-- Capability ledger: what was proven on a host, with evidence provenance.
-- The Agent-facing path can only write 'claimed'.  An operator-confirmed
-- 'verified' row (verified_at set) is the only kind used for next-step chains.
CREATE TABLE IF NOT EXISTS host_capability (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_id  TEXT NOT NULL,
    host         TEXT NOT NULL,
    verb         TEXT NOT NULL,
    object       TEXT NOT NULL DEFAULT '',
    evidence_ref TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'claimed',
    note         TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL,
    verified_by  TEXT NOT NULL DEFAULT '',
    verified_at  TEXT NOT NULL DEFAULT '',
    evidence_kind TEXT NOT NULL DEFAULT '',
    evidence_id  TEXT NOT NULL DEFAULT '',
    evidence_sha256 TEXT NOT NULL DEFAULT '',
    UNIQUE(campaign_id, host, verb, object, evidence_ref)
);

CREATE INDEX IF NOT EXISTS idx_host_capability_host ON host_capability(campaign_id, host);
