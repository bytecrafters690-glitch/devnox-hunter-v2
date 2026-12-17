package attackgraph

import (
	"strings"
	"testing"
	"time"
)

func testInput() Input {
	return Input{
		TaskID: 7,
		Assets: []Asset{
			{ID: 1, Type: "root_domain", Domain: "example.test"},
			{ID: 2, Type: "service", Domain: "app.example.test", RootDomain: "example.test", Port: 443, ServiceName: "https", HasAuth: true},
			{ID: 3, Type: "endpoint", Domain: "app.example.test", RootDomain: "example.test", URL: "https://app.example.test/login", Method: "POST", ParamCount: 2},
		},
		Findings: []Finding{
			{ID: 10, Name: "reflected XSS", VulnClass: "xss", Severity: "high", Verification: "verified", AssetIDs: []int64{3}, HasEvidence: true},
		},
	}
}

func findEntity(list []Entity, id string) (Entity, bool) {
	for _, e := range list {
		if e.StableID == id {
			return e, true
		}
	}
	return Entity{}, false
}

func TestTypedGraphDerivesEntitiesAndRelationships(t *testing.T) {
	res := Build(testInput(), DefaultLimits())
	if res.GraphDigest == "" {
		t.Fatal("expected a graph digest")
	}
	if len(res.Entities) < 4 || len(res.Relationships) < 3 {
		t.Fatalf("expected typed graph, got %d entities / %d relations", len(res.Entities), len(res.Relationships))
	}
	asset, ok := findEntity(res.Entities, "a:1")
	if !ok || asset.Kind != KindRootDomain || asset.State != StateValidated {
		t.Fatalf("root asset entity wrong: %+v (found=%v)", asset, ok)
	}
	if len(asset.Evidence) == 0 || asset.Evidence[0].AssetID != 1 {
		t.Fatalf("asset entity must cite asset evidence: %+v", asset)
	}
	svc, ok := findEntity(res.Entities, "a:2")
	if !ok || svc.State != StateValidated {
		t.Fatalf("service asset entity wrong: %+v", svc)
	}
	finding, ok := findEntity(res.Entities, "f:10")
	if !ok || finding.State != StateValidated || finding.Source != "findings" {
		t.Fatalf("verified finding should be validated: %+v", finding)
	}
	if finding.Evidence[0].FindingID != 10 {
		t.Fatalf("finding entity must cite finding evidence: %+v", finding)
	}
	var hasContains, hasFinding bool
	for _, r := range res.Relationships {
		if r.Type == RelContains && r.State == StateValidated {
			hasContains = true
		}
		if r.Type == RelHasFinding && r.State == StateValidated && r.From == "a:3" && r.To == "f:10" {
			hasFinding = true
		}
	}
	if !hasContains || !hasFinding {
		t.Fatalf("typed relationships missing (contains=%v finding=%v)", hasContains, hasFinding)
	}
}

func TestIngestedIAMRelationshipCreatesPath(t *testing.T) {
	in := testInput()
	// An attack path exists only where recorded weakness supports it: a verified
	// finding on the exposed root grounds the IAM route.
	in.Findings = append(in.Findings, Finding{ID: 11, Name: "exposed admin console", VulnClass: "auth bypass",
		Severity: "critical", Verification: "verified", AssetIDs: []int64{1}, HasEvidence: true})
	now := time.Now().UTC()
	in.ObservedAt = now
	ev := []EvidenceRef{{Kind: "manual", Ref: "lab-note:iam", Note: "authorized lab fixture"}}
	in.ExtraEntities = []Entity{
		{StableID: "x:alice", Kind: KindIdentity, Label: "alice", Source: "lab", Confidence: 0.9,
			State: StateValidated, Evidence: ev, Attributes: map[string]any{"exposed": true}},
		{StableID: "x:role-admin", Kind: KindIAMRole, Label: "admin role", Source: "lab", Confidence: 0.9,
			State: StateValidated, Evidence: ev},
		{StableID: "x:perm-write", Kind: KindPermission, Label: "write", Source: "lab", Confidence: 0.8,
			State: StateValidated, Evidence: ev},
	}
	in.ExtraRelationships = []Relationship{
		{From: "a:1", To: "x:alice", Type: RelAuthenticatesTo, Source: "lab", Confidence: 0.9,
			State: StateValidated, Evidence: ev, LastSeen: &now},
		{From: "x:alice", To: "x:role-admin", Type: RelCanAssume, Source: "lab", Confidence: 0.9,
			State: StateValidated, Evidence: ev, LastSeen: &now},
		{From: "x:role-admin", To: "x:perm-write", Type: RelGrants, Source: "lab", Confidence: 0.9,
			State: StateValidated, Evidence: ev, LastSeen: &now},
	}
	res := Build(in, DefaultLimits())
	for _, id := range []string{"x:alice", "x:role-admin", "x:perm-write"} {
		e, ok := findEntity(res.Entities, id)
		if !ok || e.Ingested != true {
			t.Fatalf("ingested entity %s missing: %+v", id, e)
		}
	}
	var fused bool
	for _, p := range res.Paths {
		if p.Entry == "a:1" && p.Target == "x:perm-write" && p.Hops >= 3 {
			fused = true
		}
	}
	if !fused {
		t.Fatalf("expected an identity->role->permission path, got %d paths: %+v", len(res.Paths), res.Paths)
	}
}

func TestInvalidRelationshipIsRejected(t *testing.T) {
	in := testInput()
	now := time.Now().UTC()
	ev := []EvidenceRef{{Kind: "manual", Ref: "note"}}
	in.ExtraEntities = []Entity{
		{StableID: "x:alice", Kind: KindIdentity, Label: "alice", Source: "lab", Confidence: 0.9,
			State: StateValidated, Evidence: ev},
	}
	in.ExtraRelationships = []Relationship{
		{From: "x:alice", To: "x:missing", Type: RelGrants, Source: "lab", Confidence: 0.9,
			State: StateValidated, Evidence: ev, LastSeen: &now},
		{From: "x:alice", To: "x:alice", Type: RelGrants, Source: "lab", Confidence: 0.9,
			State: StateValidated, Evidence: ev, LastSeen: &now},
		{From: "x:alice", To: "a:1", Type: "invented_type", Source: "lab", Confidence: 0.9,
			State: StateValidated, Evidence: ev, LastSeen: &now},
	}
	res := Build(in, DefaultLimits())
	for _, r := range res.Relationships {
		if r.From == "x:alice" && (r.To == "x:missing" || r.To == "x:alice" || r.Type == "invented_type") {
			t.Fatalf("invalid relationship entered the graph: %+v", r)
		}
	}
	joined := strings.Join(res.Notes, "\n")
	if !strings.Contains(joined, "ignored ingested relationship") {
		t.Fatalf("expected a rejection note, got %q", joined)
	}
}

func TestRejectedAndStaleRelationshipsAreNotTraversed(t *testing.T) {
	in := testInput()
	now := time.Now().UTC()
	old := now.Add(-45 * 24 * time.Hour)
	ev := []EvidenceRef{{Kind: "manual", Ref: "note"}}
	in.ObservedAt = now
	in.StaleAfter = 30 * 24 * time.Hour
	in.ExtraEntities = []Entity{
		{StableID: "x:blocked", Kind: KindIdentity, Label: "blocked", Source: "lab", Confidence: 0.9,
			State: StateValidated, Evidence: ev, Attributes: map[string]any{"exposed": true}},
		{StableID: "x:stale", Kind: KindPermission, Label: "stale", Source: "lab", Confidence: 0.5,
			State: StateHypothesized, Evidence: ev},
	}
	in.ExtraRelationships = []Relationship{
		{From: "a:1", To: "x:blocked", Type: RelGrants, Source: "lab", Confidence: 0.9,
			State: StateRejected, Evidence: ev, LastSeen: &now},
		{From: "a:1", To: "x:stale", Type: RelGrants, Source: "lab", Confidence: 0.9,
			State: StateHypothesized, Evidence: ev, LastSeen: &old},
	}
	res := Build(in, DefaultLimits())
	for _, p := range res.Paths {
		if strings.Contains(p.Target, "x:blocked") || strings.Contains(p.Target, "x:stale") {
			t.Fatalf("inactive relationship was traversed: %+v", p)
		}
	}
	var staleSeen bool
	for _, r := range res.Relationships {
		if r.To == "x:stale" {
			staleSeen = true
			if r.State != StateUnknown {
				t.Fatalf("stale relationship should be marked unknown: %+v", r)
			}
		}
	}
	if !staleSeen {
		t.Fatal("stale relationship should remain in the typed snapshot for audit")
	}
}

func TestEntityValidationRequiresEvidence(t *testing.T) {
	err := ValidateEntity(Entity{StableID: "x:1", Kind: KindPermission, Source: "lab",
		Confidence: 0.9, State: StateValidated})
	if err == nil || !strings.Contains(err.Error(), "evidence") {
		t.Fatalf("validated entity without evidence must be rejected, got %v", err)
	}
	if err := ValidateEntity(Entity{StableID: "x:2", Kind: "made_up", Source: "lab",
		Confidence: 0.9, State: StateInferred}); err == nil {
		t.Fatal("unknown kind must be rejected")
	}
	if err := ValidateRelationship(Relationship{From: "x:1", To: "x:2", Type: RelGrants,
		Source: "lab", Confidence: 0.9, State: StateValidated}, nil); err == nil {
		t.Fatal("validated relationship without evidence must be rejected")
	}
}

func TestSegmentBoundaryAndAccountIdentityAreDerived(t *testing.T) {
	in := testInput()
	in.Assets[1].Segment = "10.0.0.0/24"
	in.Assets[2].Segment = "10.0.0.0/24"
	in.Credentials = []Credential{{ID: 5, Domain: "app.example.test", Username: "alice"}}
	res := Build(in, DefaultLimits())

	bkey := "b:10.0.0.0/24"
	b, ok := findEntity(res.Entities, bkey)
	if !ok || b.Kind != KindBoundary || b.State != StateValidated {
		t.Fatalf("boundary entity wrong: %+v (found=%v)", b, ok)
	}
	if len(b.Evidence) == 0 {
		t.Fatalf("boundary entity must cite evidence: %+v", b)
	}
	members := 0
	for _, r := range res.Relationships {
		if r.From == bkey {
			t.Fatalf("a boundary must never be a traversal source: %+v", r)
		}
		if r.To == bkey && r.Type == RelWithinBoundary && r.State == StateValidated {
			members++
		}
	}
	if members != 2 {
		t.Fatalf("expected both segmented assets to join the boundary, got %d", members)
	}

	ikey := "u:app.example.test/alice"
	idn, ok := findEntity(res.Entities, ikey)
	if !ok || idn.Kind != KindIdentity || idn.State != StateValidated || idn.Source != "task_credentials" {
		t.Fatalf("account identity wrong: %+v (found=%v)", idn, ok)
	}
	if !strings.Contains(idn.Explanation, "stored") {
		t.Fatalf("identity should explain its provenance: %q", idn.Explanation)
	}
	var joined bool
	for _, r := range res.Relationships {
		if r.From == "c:5" && r.To == ikey && r.Type == RelAssociatedWith {
			joined = true
		}
	}
	if !joined {
		t.Fatal("credential should be joined to its account identity")
	}

	// Neither a boundary nor a derived account may become an entry or a target.
	for _, e := range res.EntryPoints {
		if e.Key == bkey || e.Key == ikey {
			t.Fatalf("boundary/identity must not be an entry point: %+v", e)
		}
	}
	for _, ia := range res.ImpactAssets {
		if ia.Key == bkey || ia.Key == ikey {
			t.Fatalf("boundary/identity must not be an impact target: %+v", ia)
		}
	}
}

func TestGraphDigestIgnoresTimestamps(t *testing.T) {
	in1 := testInput()
	in1.ObservedAt = time.Now().UTC()
	in2 := testInput()
	in2.ObservedAt = in1.ObservedAt.Add(48 * time.Hour)
	r1, r2 := Build(in1, DefaultLimits()), Build(in2, DefaultLimits())
	if r1.GraphDigest != r2.GraphDigest {
		t.Fatalf("digest should not depend on observation time: %s vs %s", r1.GraphDigest, r2.GraphDigest)
	}
}
