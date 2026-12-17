-- Threat-intelligence cache: NVD (CVE API 2.0), CISA KEV and EPSS.
-- Additive only. All three are public feeds; rows are reference data and are
-- never executed. NVD CPE rows drive deterministic version-range matching.

CREATE TABLE IF NOT EXISTS nvd_cves (
    cve              TEXT PRIMARY KEY,
    description      TEXT NOT NULL DEFAULT '',
    cvss_score       DOUBLE PRECISION,
    cvss_severity    TEXT NOT NULL DEFAULT '',
    cvss_vector      TEXT NOT NULL DEFAULT '',
    cvss_version     TEXT NOT NULL DEFAULT '',
    cvss_v4_score    DOUBLE PRECISION,
    cvss_v4_severity TEXT NOT NULL DEFAULT '',
    cwe              TEXT[] NOT NULL DEFAULT '{}',
    published        TIMESTAMPTZ,
    last_modified    TIMESTAMPTZ,
    vuln_status      TEXT NOT NULL DEFAULT '',
    references_count INTEGER NOT NULL DEFAULT 0,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS nvd_cves_last_modified ON nvd_cves (last_modified DESC NULLS LAST);
CREATE INDEX IF NOT EXISTS nvd_cves_severity ON nvd_cves (cvss_severity);
CREATE INDEX IF NOT EXISTS nvd_cves_score ON nvd_cves (cvss_score DESC NULLS LAST);
CREATE INDEX IF NOT EXISTS nvd_cves_description_trgm ON nvd_cves USING GIN (to_tsvector('simple', description));

-- One row per CPE match. version is the exact CPE version ('' = wildcard);
-- the start/end columns carry the advisory range when NVD expresses one.
CREATE TABLE IF NOT EXISTS nvd_cve_cpes (
    cve             TEXT NOT NULL,
    part            TEXT NOT NULL DEFAULT '',
    vendor          TEXT NOT NULL DEFAULT '',
    product         TEXT NOT NULL DEFAULT '',
    version         TEXT NOT NULL DEFAULT '',
    version_start_incl TEXT NOT NULL DEFAULT '',
    version_start_excl TEXT NOT NULL DEFAULT '',
    version_end_incl   TEXT NOT NULL DEFAULT '',
    version_end_excl   TEXT NOT NULL DEFAULT '',
    vulnerable      BOOLEAN NOT NULL DEFAULT true,
    PRIMARY KEY (cve, part, vendor, product, version,
                 version_start_incl, version_start_excl, version_end_incl, version_end_excl)
);
CREATE INDEX IF NOT EXISTS nvd_cve_cpes_product ON nvd_cve_cpes (product);
CREATE INDEX IF NOT EXISTS nvd_cve_cpes_vendor_product ON nvd_cve_cpes (vendor, product);

CREATE TABLE IF NOT EXISTS nvd_sync (
    id               INTEGER PRIMARY KEY CHECK (id = 1),
    cursor           INTEGER NOT NULL DEFAULT 0,
    total            INTEGER NOT NULL DEFAULT 0,
    backfill_done    BOOLEAN NOT NULL DEFAULT false,
    watermark        TIMESTAMPTZ,
    last_attempt     TIMESTAMPTZ,
    last_success     TIMESTAMPTZ,
    last_error       TEXT NOT NULL DEFAULT '',
    interval_seconds INTEGER NOT NULL DEFAULT 18000,
    cves_count       INTEGER NOT NULL DEFAULT 0
);
INSERT INTO nvd_sync (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS kev_vulnerabilities (
    cve               TEXT PRIMARY KEY,
    vendor_project    TEXT NOT NULL DEFAULT '',
    product           TEXT NOT NULL DEFAULT '',
    name              TEXT NOT NULL DEFAULT '',
    date_added        DATE,
    due_date          DATE,
    ransomware        TEXT NOT NULL DEFAULT '',
    required_action   TEXT NOT NULL DEFAULT '',
    notes             TEXT NOT NULL DEFAULT '',
    short_description TEXT NOT NULL DEFAULT '',
    synced_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS kev_due_date ON kev_vulnerabilities (due_date DESC NULLS LAST);

CREATE TABLE IF NOT EXISTS kev_sync (
    id               INTEGER PRIMARY KEY CHECK (id = 1),
    catalog_version  TEXT NOT NULL DEFAULT '',
    count            INTEGER NOT NULL DEFAULT 0,
    last_attempt     TIMESTAMPTZ,
    last_success     TIMESTAMPTZ,
    last_error       TEXT NOT NULL DEFAULT '',
    interval_seconds INTEGER NOT NULL DEFAULT 18000
);
INSERT INTO kev_sync (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS epss_scores (
    cve        TEXT PRIMARY KEY,
    score      DOUBLE PRECISION NOT NULL,
    percentile DOUBLE PRECISION NOT NULL,
    score_date TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS epss_scores_percentile ON epss_scores (percentile DESC);

CREATE TABLE IF NOT EXISTS epss_sync (
    id               INTEGER PRIMARY KEY CHECK (id = 1),
    model_version    TEXT NOT NULL DEFAULT '',
    score_date       TIMESTAMPTZ,
    count            INTEGER NOT NULL DEFAULT 0,
    last_attempt     TIMESTAMPTZ,
    last_success     TIMESTAMPTZ,
    last_error       TEXT NOT NULL DEFAULT '',
    interval_seconds INTEGER NOT NULL DEFAULT 18000
);
INSERT INTO epss_sync (id) VALUES (1) ON CONFLICT (id) DO NOTHING;
