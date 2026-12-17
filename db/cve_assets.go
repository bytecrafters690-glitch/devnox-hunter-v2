package db

import (
	"encoding/json"

	"github.com/Autumn-27/artex/cvekb"
)

// The curated CVE knowledge layer matches recorded facts only: the task's
// assets (with their fingerprint list) and the task's dependency findings that
// name a CVE. This loader is read-only and bounded like the attack-graph one.

const (
	cveAssetLimit   = 5000
	cveFindingLimit = 2000
)

// CVEMatchInput loads the material of one task for cvekb.Lookup: every
// task-linked asset with its technologies, and the task's findings whose name
// or class can carry a CVE id. No credential, evidence or secret is read.
func (s *AssetStore) CVEMatchInput(taskID int64) ([]cvekb.Asset, []cvekb.Finding, error) {
	assets := make([]cvekb.Asset, 0, 64)
	findings := make([]cvekb.Finding, 0, 32)
	if taskID <= 0 || s == nil || s.db == nil {
		return assets, findings, nil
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
SELECT a.id, COALESCE(a.type,''), COALESCE(a.domain,''), COALESCE(a.url,''),
       COALESCE(a.service_name,''), COALESCE(a.app_name,''), COALESCE(a.page_title,''),
       COALESCE(array_to_json(a.technologies)::text,'[]')
FROM assets a JOIN ids ON ids.asset_id = a.id
ORDER BY a.id
LIMIT $2`, taskID, cveAssetLimit)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var a cvekb.Asset
		var techs string
		if err := rows.Scan(&a.ID, &a.Type, &a.Domain, &a.URL,
			&a.ServiceName, &a.AppName, &a.PageTitle, &techs); err != nil {
			return nil, nil, err
		}
		_ = json.Unmarshal([]byte(techs), &a.Technologies)
		assets = append(assets, a)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}

	frows, err := s.db.Query(`
SELECT f.id, COALESCE(f.name,''), COALESCE(f.vulnclass,''), COALESCE(f.asset_ids::text,'[]')
FROM findings f
WHERE f.task_id=$1
  AND (COALESCE(f.vulnclass,'')='dependency' OR f.name ~ 'CVE-[0-9]{4}-[0-9]{4,}')
ORDER BY f.id
LIMIT $2`, taskID, cveFindingLimit)
	if err != nil {
		return nil, nil, err
	}
	defer frows.Close()
	for frows.Next() {
		var f cvekb.Finding
		var assetIDs string
		if err := frows.Scan(&f.ID, &f.Name, &f.VulnClass, &assetIDs); err != nil {
			return nil, nil, err
		}
		_ = json.Unmarshal([]byte(assetIDs), &f.AssetIDs)
		findings = append(findings, f)
	}
	if err := frows.Err(); err != nil {
		return nil, nil, err
	}
	return assets, findings, nil
}
