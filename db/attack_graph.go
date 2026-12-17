package db

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Autumn-27/artex/attackgraph"
)

// Caps on the rows handed to the attack-graph analytics. They mirror the
// package's default limits so the database read stays bounded even before the
// pure layer applies its own bounds.
const (
	attackGraphAssetLimit      = 5000
	attackGraphFindingLimit    = 2000
	attackGraphCredentialLimit = 2000
)

// AttackGraphInput loads the recorded material of one task for the attack-graph
// analytics layer: every task-linked asset and every asset referenced by one of
// the task's findings, the findings themselves, and the task's stored
// credentials. Credential secrets are never selected.
//
// This is a read-only query. The analytics layer is the only place topology is
// derived; this loader contributes facts (rows) only.
func (s *AssetStore) AttackGraphInput(taskID int64) (*attackgraph.Input, error) {
	in := &attackgraph.Input{TaskID: taskID}
	if taskID <= 0 || s == nil || s.db == nil {
		return in, nil
	}

	rows, err := s.db.Query(`
WITH ids AS (
    SELECT asset_id FROM task_asset_links WHERE task_id=$1
    UNION
    SELECT e.v::bigint
      FROM findings f
      CROSS JOIN LATERAL jsonb_array_elements_text(f.asset_ids) AS e(v)
     WHERE f.task_id=$1 AND jsonb_typeof(f.asset_ids)='array' AND e.v ~ '^[0-9]+$'
)
SELECT a.id, a.type, COALESCE(a.company_id,0),
       COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.ip,''),
       COALESCE(a.url,''), COALESCE(a.port,0), COALESCE(a.service_type,''),
       COALESCE(a.service_name,''), COALESCE(a.app_name,''), COALESCE(a.page_title,''),
       COALESCE(a.record_type,''), COALESCE(array_to_json(a.record_value)::text,'[]'),
       COALESCE(array_to_json(a.bound_domains)::text,'[]'),
       COALESCE(array_length(a.auth,1),0) > 0,
       COALESCE(array_length(a.params,1),0),
       COALESCE(a.method,''), COALESCE(a.c_segment::text,'')
FROM assets a JOIN ids ON ids.asset_id = a.id
ORDER BY a.id
LIMIT $2`, taskID, attackGraphAssetLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var a attackgraph.Asset
		var recordValues, boundDomains string
		if err := rows.Scan(&a.ID, &a.Type, &a.CompanyID,
			&a.Domain, &a.RootDomain, &a.IP,
			&a.URL, &a.Port, &a.ServiceType,
			&a.ServiceName, &a.AppName, &a.PageTitle,
			&a.RecordType, &recordValues, &boundDomains,
			&a.HasAuth, &a.ParamCount, &a.Method, &a.Segment); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(recordValues), &a.RecordValues)
		_ = json.Unmarshal([]byte(boundDomains), &a.BoundDomains)
		in.Assets = append(in.Assets, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// A remediation verdict is trusted only when it compares against the newest
	// stored verification run: the newest fully_fixed comparison marks the
	// finding fixed; a later verification that reproduces the weakness clears it.
	// This is what makes an independently verified fix lower path risk without
	// ever letting a stale or failed retest do so.
	frows, err := s.db.Query(`
SELECT f.id, COALESCE(f.node_id,0), COALESCE(f.name,''), COALESCE(f.vulnclass,''), COALESCE(f.severity,''),
       COALESCE(f.status,''), COALESCE(f.verification_status,'unverified'), COALESCE(f.poe_level,0),
       COALESCE(f.asset_ids::text,'[]'), COALESCE(length(f.evidence),0) > 0,
       COALESCE((SELECT r.verdict FROM finding_retests r
                  WHERE r.finding_id=f.id AND r.status='completed'
                  ORDER BY r.finished_at DESC NULLS LAST, r.id DESC LIMIT 1),''),
       COALESCE((SELECT CASE WHEN v.outcome='fully_fixed' AND v.after_verification_id = (
                     SELECT fv.id FROM finding_verifications fv
                      WHERE fv.finding_id=f.id ORDER BY fv.id DESC LIMIT 1)
                   THEN 'fixed' ELSE '' END
                 FROM remediation_verifications v
                WHERE v.finding_id=f.id ORDER BY v.id DESC LIMIT 1),'')
FROM findings f
WHERE f.task_id=$1
ORDER BY f.id
LIMIT $2`, taskID, attackGraphFindingLimit)
	if err != nil {
		return nil, err
	}
	defer frows.Close()
	for frows.Next() {
		var f attackgraph.Finding
		var assetIDs, remediationVerdict string
		if err := frows.Scan(&f.ID, &f.NodeID, &f.Name, &f.VulnClass, &f.Severity,
			&f.Status, &f.Verification, &f.POE, &assetIDs, &f.HasEvidence, &f.Retest,
			&remediationVerdict); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(assetIDs), &f.AssetIDs)
		// The newest verified remediation outranks an older legacy retest verdict.
		if remediationVerdict != "" {
			f.Retest = remediationVerdict
		}
		in.Findings = append(in.Findings, f)
	}
	if err := frows.Err(); err != nil {
		return nil, err
	}

	crows, err := s.db.Query(`
SELECT id, domain, username, COALESCE(source,'user')
FROM task_credentials
WHERE task_id=$1
ORDER BY id
LIMIT $2`, taskID, attackGraphCredentialLimit)
	if err != nil {
		return nil, err
	}
	defer crows.Close()
	for crows.Next() {
		var c attackgraph.Credential
		if err := crows.Scan(&c.ID, &c.Domain, &c.Username, &c.Source); err != nil {
			return nil, err
		}
		in.Credentials = append(in.Credentials, c)
	}
	if err := crows.Err(); err != nil {
		return nil, err
	}

	// Explicitly ingested identity / control-plane material (migration 0021) is
	// merged into the derivation as attributed facts. Only ingested rows are
	// loaded; derived rows are reproduced by this build.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if entities, err := s.db.StoredGraphEntities(ctx, taskID, true, attackGraphAssetLimit); err != nil {
		return nil, err
	} else {
		in.ExtraEntities = entities
	}
	if rels, err := s.db.StoredGraphRelationships(ctx, taskID, true, attackGraphCredentialLimit); err != nil {
		return nil, err
	} else {
		in.ExtraRelationships = rels
	}
	in.ObservedAt = time.Now().UTC()
	return in, nil
}

// AttackGraphInput is the database-level entry point used by callers that hold a
// *DB rather than an AssetStore.
func (d *DB) AttackGraphInput(taskID int64) (*attackgraph.Input, error) {
	return d.Assets().AttackGraphInput(taskID)
}
