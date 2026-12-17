-- Milestone D.1: first-class typed attack graph.
-- Additive only: new tables and indexes. No existing table, row, checksum or
-- constraint is modified.
--
-- graph_entities       current state of every typed node (assets, services,
--                      findings, identities, IAM roles, permissions, groups,
--                      trusts, controls, boundaries, cloud resources)
-- graph_relationships  typed, provenance-bearing edges between entities
-- graph_events         append-only history of ingestion and state changes
--
-- Rows derived from recorded facts are written by the graph refresh with
-- ingested=false. Operator/agent supplied entities and relationships are
-- written by the ingest endpoint with ingested=true and are never overwritten
-- by a later derivation.

CREATE TABLE IF NOT EXISTS graph_entities (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    stable_id   TEXT NOT NULL,
    kind        TEXT NOT NULL CHECK (kind IN
                 ('root_domain','subdomain','ip','host','service','endpoint','app',
                  'credential','finding','identity','iam_role','permission','group',
                  'trust','control','boundary','cloud_resource')),
    label       TEXT NOT NULL DEFAULT '',
    asset_id    BIGINT REFERENCES assets(id) ON DELETE SET NULL,
    finding_id  BIGINT REFERENCES findings(id) ON DELETE SET NULL,
    attributes  JSONB NOT NULL DEFAULT '{}',
    source      TEXT NOT NULL DEFAULT '',
    confidence  DOUBLE PRECISION NOT NULL DEFAULT 0
                 CHECK (confidence >= 0 AND confidence <= 1),
    state       TEXT NOT NULL DEFAULT 'unknown' CHECK (state IN
                 ('hypothesized','inferred','partially_validated','validated',
                  'rejected','blocked','unknown')),
    evidence    JSONB NOT NULL DEFAULT '[]',
    explanation TEXT NOT NULL DEFAULT '',
    ingested    BOOLEAN NOT NULL DEFAULT false,
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, stable_id)
);
CREATE INDEX IF NOT EXISTS idx_graph_entities_task_kind ON graph_entities (task_id, kind);
CREATE INDEX IF NOT EXISTS idx_graph_entities_task_state ON graph_entities (task_id, state);
CREATE INDEX IF NOT EXISTS idx_graph_entities_task_seen ON graph_entities (task_id, last_seen DESC);

CREATE TABLE IF NOT EXISTS graph_relationships (
    id              BIGSERIAL PRIMARY KEY,
    task_id         BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    stable_id       TEXT NOT NULL,
    src_entity_id   BIGINT NOT NULL REFERENCES graph_entities(id) ON DELETE CASCADE,
    dst_entity_id   BIGINT NOT NULL REFERENCES graph_entities(id) ON DELETE CASCADE,
    rel_type        TEXT NOT NULL CHECK (rel_type IN
                     ('contains','resolves_to','exposes','hosts','has_finding',
                      'stores_credential','has_credential','authenticates_to',
                      'member_of','grants','can_assume','trusts','protects',
                      'within_boundary','reachable_via','covers','associated_with')),
    source          TEXT NOT NULL DEFAULT '',
    confidence      DOUBLE PRECISION NOT NULL DEFAULT 0
                     CHECK (confidence >= 0 AND confidence <= 1),
    state           TEXT NOT NULL DEFAULT 'unknown' CHECK (state IN
                     ('hypothesized','inferred','partially_validated','validated',
                      'rejected','blocked','unknown')),
    evidence        JSONB NOT NULL DEFAULT '[]',
    explanation     TEXT NOT NULL DEFAULT '',
    ingested        BOOLEAN NOT NULL DEFAULT false,
    first_seen      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, src_entity_id, rel_type, dst_entity_id),
    UNIQUE (task_id, stable_id)
);
CREATE INDEX IF NOT EXISTS idx_graph_relationships_task_type
    ON graph_relationships (task_id, rel_type);
CREATE INDEX IF NOT EXISTS idx_graph_relationships_task_state
    ON graph_relationships (task_id, state);
CREATE INDEX IF NOT EXISTS idx_graph_relationships_task_src
    ON graph_relationships (task_id, src_entity_id);
CREATE INDEX IF NOT EXISTS idx_graph_relationships_task_dst
    ON graph_relationships (task_id, dst_entity_id);

CREATE TABLE IF NOT EXISTS graph_events (
    id              BIGSERIAL PRIMARY KEY,
    task_id         BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    entity_id       BIGINT REFERENCES graph_entities(id) ON DELETE SET NULL,
    relationship_id BIGINT REFERENCES graph_relationships(id) ON DELETE SET NULL,
    stable_id       TEXT NOT NULL DEFAULT '',
    kind            TEXT NOT NULL,
    previous_state  TEXT NOT NULL DEFAULT '',
    state           TEXT NOT NULL DEFAULT '',
    reason          TEXT NOT NULL DEFAULT '',
    detail          JSONB NOT NULL DEFAULT '{}',
    created_by      TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_graph_events_task ON graph_events (task_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_graph_events_stable ON graph_events (task_id, stable_id, id DESC);
