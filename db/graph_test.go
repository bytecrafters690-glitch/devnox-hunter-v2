package db

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/attackgraph"
)

// TestTypedGraphSnapshotAndIngest requires PostgreSQL. It verifies the two
// writers share the 0021 tables without overwriting each other: a refresh
// records state changes, an explicit ingest never rewrites a derived row, and
// rejected writes leave no rows behind.
func TestTypedGraphSnapshotAndIngest(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTask("typed graph store", "graph persistence", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })

	ctx := context.Background()
	assetEv := []attackgraph.EvidenceRef{{Kind: "asset", Ref: "asset:1", AssetID: 1}}
	findingEv := []attackgraph.EvidenceRef{{Kind: "finding", Ref: "finding:10", FindingID: 10}}
	entities := []attackgraph.Entity{
		{StableID: "a:1", Kind: attackgraph.KindRootDomain, Label: "example.test", Source: "assets",
			Confidence: 1, State: attackgraph.StateValidated, Evidence: assetEv},
		{StableID: "f:10", Kind: attackgraph.KindFinding, Label: "#10 xss", Source: "findings",
			Confidence: 0.35, State: attackgraph.StateHypothesized, Evidence: findingEv},
	}
	relationships := []attackgraph.Relationship{
		{StableID: "a:1|has_finding|f:10", From: "a:1", To: "f:10", Type: attackgraph.RelHasFinding,
			Source: "derivation", Confidence: 0.5, State: attackgraph.StateHypothesized, Cost: 0.5, Evidence: findingEv},
	}

	first, err := d.ReplaceGraphSnapshot(ctx, task.ID, entities, relationships)
	if err != nil {
		t.Fatal(err)
	}
	if first.Entities != 2 || first.Relationships != 1 || first.EntityEvents != 2 || first.RelationEvents != 1 {
		t.Fatalf("first snapshot counts wrong: %+v", first)
	}

	// Unchanged refresh must not append history.
	again, err := d.ReplaceGraphSnapshot(ctx, task.ID, entities, relationships)
	if err != nil {
		t.Fatal(err)
	}
	if again.EntityEvents != 0 || again.RelationEvents != 0 {
		t.Fatalf("a re-observation should not create events: %+v", again)
	}

	// A state change is recorded once.
	entities[1].State = attackgraph.StateValidated
	relationships[0].State = attackgraph.StateValidated
	changed, err := d.ReplaceGraphSnapshot(ctx, task.ID, entities, relationships)
	if err != nil {
		t.Fatal(err)
	}
	if changed.EntityEvents != 1 || changed.RelationEvents != 1 {
		t.Fatalf("expected one entity and one relation state change: %+v", changed)
	}

	// An explicit ingest is stored with ingested=true.
	manual := []attackgraph.EvidenceRef{{Kind: "manual", Ref: "lab:alice", Note: "authorized fixture"}}
	ingested, _, err := d.IngestGraph(ctx, task.ID, []attackgraph.Entity{
		{StableID: "x:alice", Kind: attackgraph.KindIdentity, Label: "alice", Source: "lab",
			Confidence: 0.9, State: attackgraph.StateValidated, Evidence: manual},
	}, []attackgraph.Relationship{
		{From: "a:1", To: "x:alice", Type: attackgraph.RelGrants, Source: "lab",
			Confidence: 0.9, State: attackgraph.StateValidated, Evidence: manual},
	}, "tester")
	if err != nil {
		t.Fatal(err)
	}
	if len(ingested) != 1 || !ingested[0].Ingested || ingested[0].StableID != "x:alice" {
		t.Fatalf("ingest should return the stored ingested row: %+v", ingested)
	}

	// A refresh must not overwrite the ingested row: it may not even exist in the
	// derived snapshot, and a stale derived entity would be ignored.
	if _, err := d.ReplaceGraphSnapshot(ctx, task.ID, entities, relationships); err != nil {
		t.Fatal(err)
	}
	stored, err := d.StoredGraphEntities(ctx, task.ID, true, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 || stored[0].StableID != "x:alice" {
		t.Fatalf("ingested-only load wrong: %+v", stored)
	}

	// An explicit ingest cannot rewrite a derived node.
	if _, _, err := d.IngestGraph(ctx, task.ID, []attackgraph.Entity{
		{StableID: "a:1", Kind: attackgraph.KindRootDomain, Label: "hijacked", Source: "lab",
			Confidence: 0.9, State: attackgraph.StateHypothesized, Evidence: manual},
	}, nil, "tester"); err == nil || !strings.Contains(err.Error(), "derived") {
		t.Fatalf("ingest over a derived entity must be refused, got %v", err)
	}

	// A relationship to an unknown endpoint is refused.
	if _, _, err := d.IngestGraph(ctx, task.ID, nil, []attackgraph.Relationship{
		{From: "a:1", To: "x:missing", Type: attackgraph.RelGrants, Source: "lab",
			Confidence: 0.9, State: attackgraph.StateValidated, Evidence: manual},
	}, "tester"); err == nil {
		t.Fatal("relationship with an unknown endpoint must be refused")
	}

	all, rels, total, err := d.ListGraph(ctx, task.ID, "", "", "", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(all) != 3 || len(rels) != 2 {
		t.Fatalf("list graph wrong: total=%d entities=%d rels=%d", total, len(all), len(rels))
	}
	findings, _, ftotal, err := d.ListGraph(ctx, task.ID, "finding", "validated", "", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if ftotal != 1 || len(findings) != 1 || findings[0].StableID != "f:10" {
		t.Fatalf("kind/state filter wrong: %+v", findings)
	}

	detail, incident, history, err := d.GraphEntityDetail(ctx, task.ID, "x:alice")
	if err != nil {
		t.Fatal(err)
	}
	if detail.StableID != "x:alice" || len(incident) != 1 || len(history) == 0 {
		t.Fatalf("entity detail wrong: detail=%+v incident=%d history=%d", detail, len(incident), len(history))
	}
	if history[0].Kind != "ingested" {
		t.Fatalf("expected an ingested history event, got %+v", history[0])
	}
}
