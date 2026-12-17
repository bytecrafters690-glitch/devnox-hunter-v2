package db

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/attackgraph"
)

// TestAttackGraphInputLoadsTaskFacts requires PostgreSQL. It verifies the loader
// reads task-linked assets (including assets referenced only by a finding), the
// findings with their verification/retest state, and credentials without ever
// selecting a credential secret.
func TestAttackGraphInputLoadsTaskFacts(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	// Registered before the fixture cleanup below: t.Cleanup runs LIFO, and a
	// deferred Close would run first and silently turn the row deletes into
	// no-ops, leaking fixtures into the shared test database.
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTask("attack graph loader", "load task facts", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// uq_av2_root_domain is global and the test database survives between runs,
	// so every fixture domain must be unique per run (a fixed domain collides as
	// soon as an earlier run leaves a row behind).
	base := fmt.Sprintf("graph-%d-%d.example.test", task.ID, time.Now().UnixNano())
	appHost := "app." + base
	orphanHost := "db." + base

	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE $1 = ANY(task_ids)`, task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE domain LIKE '%' || $1`, base)
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})

	var rootID, subID, svcID, endpointID int64
	insert := func(q string, dst *int64, args ...any) {
		t.Helper()
		if err := d.QueryRow(q, args...).Scan(dst); err != nil {
			t.Fatal(err)
		}
	}
	insert(`INSERT INTO assets(type,domain,root_domain,task_ids,last_seen)
		VALUES ('root_domain',$1,$1,ARRAY[$2]::bigint[],now()) RETURNING id`, &rootID, base, task.ID)
	insert(`INSERT INTO assets(type,domain,root_domain,task_ids,last_seen)
		VALUES ('subdomain',$1,$2,ARRAY[$3]::bigint[],now()) RETURNING id`, &subID, appHost, base, task.ID)
	insert(`INSERT INTO assets(type,domain,url,service_name,port,auth,c_segment,task_ids,last_seen)
		VALUES ('service',$1,$2,'nginx',443,
		        ARRAY['{"type":"cookie"}'::jsonb],'10.9.0.0/24'::cidr,ARRAY[$3]::bigint[],now()) RETURNING id`, &svcID, appHost, "https://"+appHost, task.ID)
	insert(`INSERT INTO assets(type,url,method,params,task_ids,last_seen)
		VALUES ('endpoint',$1,'POST',
		        ARRAY['{"location":"body","name":"role"}'::jsonb],ARRAY[$2]::bigint[],now()) RETURNING id`, &endpointID, "https://"+appHost+"/admin", task.ID)
	// An asset referenced only by a finding, not linked to the task directly.
	var orphanID int64
	insert(`INSERT INTO assets(type,domain,last_seen) VALUES ('subdomain',$1,now()) RETURNING id`, &orphanID, orphanHost)

	verifiedID, err := d.AddFinding(task.ID, 0, "sqli", "SQL injection", "high", "summary", "evidence", "worker",
		[]int64{subID, orphanID})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingVerification(verifiedID, VerificationVerified, 3, ""); err != nil {
		t.Fatal(err)
	}
	fixedID, err := d.AddFinding(task.ID, 0, "xss", "Stored XSS", "medium", "", "", "worker", []int64{endpointID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO finding_retests(finding_id,status,verdict,snapshot)
		VALUES ($1,'completed','fixed','{}'::jsonb)`, fixedID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_credentials(task_id,domain,username,password,source)
		VALUES ($1,'app.graph.example.test','admin','super-secret','agent')`, task.ID); err != nil {
		t.Fatal(err)
	}

	in, err := d.AttackGraphInput(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if in.TaskID != task.ID || len(in.Assets) != 5 {
		t.Fatalf("task/assets = %d/%d, want %d/5", in.TaskID, len(in.Assets), task.ID)
	}
	if len(in.Findings) != 2 || len(in.Credentials) != 1 {
		t.Fatalf("findings/credentials = %d/%d, want 2/1", len(in.Findings), len(in.Credentials))
	}
	var service, endpoint attackgraph.Asset
	for _, a := range in.Assets {
		switch a.ID {
		case svcID:
			service = a
		case endpointID:
			endpoint = a
		}
	}
	if !service.HasAuth || service.Port != 443 || service.ServiceName != "nginx" {
		t.Fatalf("service = %+v, want auth/443/nginx", service)
	}
	if service.Segment != "10.9.0.0/24" {
		t.Fatalf("service segment = %q, want the recorded network segment", service.Segment)
	}
	if endpoint.Method != "POST" || endpoint.ParamCount != 1 {
		t.Fatalf("endpoint = %+v, want POST with one parameter", endpoint)
	}
	byID := map[int64]attackgraph.Finding{}
	for _, f := range in.Findings {
		byID[f.ID] = f
	}
	if f := byID[verifiedID]; f.Verification != VerificationVerified || f.POE != 3 || len(f.AssetIDs) != 2 || !f.HasEvidence {
		t.Fatalf("verified finding = %+v", f)
	}
	if f := byID[fixedID]; f.Retest != "fixed" {
		t.Fatalf("fixed finding retest = %q, want fixed", f.Retest)
	}
	if in.Credentials[0].Username != "admin" || in.Credentials[0].Source != "agent" {
		t.Fatalf("credential = %+v", in.Credentials[0])
	}

	// The analytics layer then excludes the retested-fixed finding and keeps the
	// verified one on the attack path to the protected endpoint.
	res := attackgraph.Build(*in, attackgraph.Limits{})
	if len(res.Excluded) != 1 || res.Excluded[0].FindingID != fixedID {
		t.Fatalf("excluded = %+v, want the retested-fixed finding", res.Excluded)
	}
	var endpointImpact *attackgraph.ImpactAsset
	for i := range res.ImpactAssets {
		if res.ImpactAssets[i].AssetID == endpointID {
			endpointImpact = &res.ImpactAssets[i]
		}
	}
	if endpointImpact == nil || !endpointImpact.Reachable || !endpointImpact.Compromised {
		t.Fatalf("endpoint impact = %+v, want reachable and compromised", endpointImpact)
	}
	if len(res.RankedFindings) != 1 || res.RankedFindings[0].FindingID != verifiedID {
		t.Fatalf("ranked = %+v, want only the verified finding", res.RankedFindings)
	}

	// Ingested identity material is merged into a later derivation as attributed
	// extras, never as another write path for recorded facts.
	ctx := context.Background()
	ev := []attackgraph.EvidenceRef{{Kind: "manual", Ref: "lab:role", Note: "authorized fixture"}}
	if _, _, err := d.IngestGraph(ctx, task.ID, []attackgraph.Entity{
		{StableID: "x:role-admin", Kind: attackgraph.KindIAMRole, Label: "admin role", Source: "lab",
			Confidence: 0.9, State: attackgraph.StateValidated, Evidence: ev},
		{StableID: "x:perm-write", Kind: attackgraph.KindPermission, Label: "write", Source: "lab",
			Confidence: 0.9, State: attackgraph.StateValidated, Evidence: ev},
	}, []attackgraph.Relationship{
		{From: "x:role-admin", To: "x:perm-write", Type: attackgraph.RelGrants, Source: "lab",
			Confidence: 0.9, State: attackgraph.StateValidated, Evidence: ev},
	}, "tester"); err != nil {
		t.Fatal(err)
	}
	merged, err := d.AttackGraphInput(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged.ExtraEntities) != 2 || len(merged.ExtraRelationships) != 1 {
		t.Fatalf("extras = %d/%d, want 2/1", len(merged.ExtraEntities), len(merged.ExtraRelationships))
	}
	if merged.ObservedAt.IsZero() {
		t.Fatal("loader must stamp the observation time")
	}
}

// TestAttackGraphInputAppliesVerifiedRemediation requires PostgreSQL. It proves
// an independently verified fix (the newest stored verification is the "after"
// run of a fully_fixed comparison) feeds back into the evidence the graph sees,
// and that a later reproduction clears it again. A stale or failed retest can
// never mark a finding fixed.
func TestAttackGraphInputAppliesVerifiedRemediation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTask("attack graph remediation", "verified fix feedback", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("remed-%d-%d.example.test", task.ID, time.Now().UnixNano())
	var svcID int64
	if err := d.QueryRow(`INSERT INTO assets(type,domain,url,service_name,port,auth,task_ids,last_seen)
		VALUES ('service',$1,$2,'nginx',443,ARRAY['{"type":"cookie"}'::jsonb],ARRAY[$3]::bigint[],now()) RETURNING id`,
		base, "https://"+base, task.ID).Scan(&svcID); err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(task.ID, 0, "xss", "Reflected XSS", "medium", "summary", "evidence", "worker", []int64{svcID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, q := range []string{
			`DELETE FROM remediation_events WHERE finding_id=$1`,
			`DELETE FROM remediation_verifications WHERE finding_id=$1`,
			`DELETE FROM remediation_records WHERE finding_id=$1`,
			`DELETE FROM finding_verifications WHERE finding_id=$1`,
			`DELETE FROM findings WHERE id=$1`,
		} {
			_, _ = d.Exec(q, fid)
		}
		_, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, svcID)
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})

	ctx := context.Background()
	rec, err := d.EnsureRemediationRecord(ctx, task.ID, fid, map[string]any{"title": "escape the parameter"}, "tester")
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"recommended", "approved", "in_progress"} {
		if rec, err = d.TransitionRemediation(ctx, task.ID, fid, rec.State, step, "operator", "fix approved", "tester"); err != nil {
			t.Fatalf("transition to %s: %v", step, err)
		}
	}
	// The before observation predates the applied transition.
	before, err := d.RecordFindingVerification(ctx, FindingVerificationInput{
		FindingID: fid, TaskID: task.ID, State: VerificationRunConfirmed,
		VulnClass: "xss", Probe: "reflection", POE: 2, Outcome: "confirmed",
		Evidence: []byte(`{"side":"before"}`), Reasoning: "the marker was reflected raw", Requests: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"applied", "verification_pending"} {
		if rec, err = d.TransitionRemediation(ctx, task.ID, fid, rec.State, step, "operator", "fix deployed", "tester"); err != nil {
			t.Fatalf("transition to %s: %v", step, err)
		}
	}
	after, err := d.RecordFindingVerification(ctx, FindingVerificationInput{
		FindingID: fid, TaskID: task.ID, State: VerificationRunRejected,
		VulnClass: "xss", Probe: "reflection", POE: 0, Outcome: "not_reproduced",
		Evidence: []byte(`{"side":"after"}`), Reasoning: "the marker is escaped now", Requests: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.ApplyRemediationVerification(ctx, task.ID, fid, "resolved", RemediationVerification{
		BeforeVerificationID: &before.ID, AfterVerificationID: &after.ID,
		Outcome: "fully_fixed", Comparison: []byte(`{"outcome":"fully_fixed"}`),
		Reason: "the before/after comparison shows the marker escaped", CreatedBy: "tester",
	}); err != nil {
		t.Fatal(err)
	}

	in, err := d.AttackGraphInput(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(in.Findings) != 1 || in.Findings[0].Retest != "fixed" {
		t.Fatalf("finding after a verified fix = %+v, want retest fixed", in.Findings)
	}
	res := attackgraph.Build(*in, attackgraph.Limits{})
	if len(res.Excluded) != 1 || res.Excluded[0].FindingID != fid {
		t.Fatalf("fixed finding must leave the graph: excluded=%+v", res.Excluded)
	}

	// A later reproduction outranks the older remediation comparison.
	if _, err := d.RecordFindingVerification(ctx, FindingVerificationInput{
		FindingID: fid, TaskID: task.ID, State: VerificationRunConfirmed,
		VulnClass: "xss", Probe: "reflection", POE: 3, Outcome: "confirmed",
		Evidence: []byte(`{"side":"reproduced"}`), Reasoning: "the marker is reflected again", Requests: 2,
	}); err != nil {
		t.Fatal(err)
	}
	in, err = d.AttackGraphInput(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if in.Findings[0].Retest != "" {
		t.Fatalf("a newer reproduction must clear the stale fixed verdict, got %q", in.Findings[0].Retest)
	}
}
