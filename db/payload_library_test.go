package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestPayloadLibraryLifecycle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	ctx := context.Background()

	// Unique class per run: the shared test DB accumulates authored rows, and a
	// fixed class would eventually crowd this row out of the result limit.
	class := fmt.Sprintf("sqli_t%d", time.Now().UnixNano())

	// Author a payload — confidence must start at 0.3.
	p, err := d.InsertAuthoredPayload(ctx, PayloadAuthorInput{
		Class: class, Tech: []string{"mysql"}, ParamType: []string{"query"},
		Payload: "' OR SLEEP(5)-- -", Encoding: "raw",
		VerifyHint: "response delay >= 5s vs baseline", ExpectedSignal: "timing delta",
		Author: "test-worker",
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.Source != "authored" || p.Confidence != 0.3 {
		t.Fatalf("authored row wrong: %+v", p)
	}

	// Validation gates.
	if _, err := d.InsertAuthoredPayload(ctx, PayloadAuthorInput{Class: "xss", Payload: "<x>"}); err == nil {
		t.Fatal("missing verify_hint accepted")
	}
	if _, err := d.InsertAuthoredPayload(ctx, PayloadAuthorInput{Payload: "x", VerifyHint: "h"}); err == nil {
		t.Fatal("missing class accepted")
	}

	// Tiered selection returns class matches ordered best-tier first. The
	// shared test DB accumulates authored rows across runs, so assert presence
	// (tier ordering itself is unit-tested in payload_select_test.go).
	in := PayloadSelectInput{Class: class, Tech: "mysql", ParamType: "query", Limit: 5}
	rows, err := d.SelectPayloads(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("no sqli payloads selected")
	}
	found := false
	for _, r := range rows {
		if r.ID == p.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("authored payload not selected: %+v", rows)
	}

	// Miss then hits: miss_count/miss confidence decay, hits promote.
	if _, err := d.RecordPayloadOutcome(ctx, p.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordPayloadOutcome(ctx, p.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordPayloadOutcome(ctx, p.ID, true); err != nil {
		t.Fatal(err)
	}
	got, err := d.ListPayloads(ctx, class, "authored", 10)
	if err != nil {
		t.Fatal(err)
	}
	var mine *PayloadEntry
	for _, r := range got {
		if r.ID == p.ID {
			mine = r
		}
	}
	if mine == nil {
		t.Fatal("authored row missing after outcomes")
	}
	if mine.HitCount != 2 || mine.MissCount != 1 {
		t.Fatalf("counts wrong: %+v", mine)
	}
	// 0.3 + 0.10*2 - 0.05*1 = 0.45 effective.
	if eff := mine.EffectiveConfidence(); eff < 0.44 || eff > 0.46 {
		t.Fatalf("effective confidence = %v, want ~0.45", eff)
	}

	// Decay sweep only touches authored rows with dominant misses.
	bad, err := d.InsertAuthoredPayload(ctx, PayloadAuthorInput{
		Class: "xss", Payload: "<svg onload=alert(1)>", VerifyHint: "reflection check", Author: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if _, err := d.RecordPayloadOutcome(ctx, bad.ID, false); err != nil {
			t.Fatal(err)
		}
	}
	before, _ := d.ListPayloads(ctx, "xss", "authored", 10)
	var bb *PayloadEntry
	for _, r := range before {
		if r.ID == bad.ID {
			bb = r
		}
	}
	n, err := d.SweepPayloadDecay(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n < 1 {
		t.Fatal("decay sweep touched nothing")
	}
	after, _ := d.ListPayloads(ctx, "xss", "authored", 10)
	for _, r := range after {
		if r.ID == bad.ID {
			if r.Confidence >= bb.Confidence {
				t.Fatalf("decay did not reduce confidence: %v -> %v", bb.Confidence, r.Confidence)
			}
		}
	}
}
