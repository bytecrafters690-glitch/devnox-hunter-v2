package db

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestOOBInteractionLifecycle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	ctx := context.Background()

	token := fmt.Sprintf("artex-oob-%024x", time.Now().UnixNano())
	if hit, err := d.OOBTokenHit(ctx, token); err != nil || hit {
		t.Fatalf("pre-hit: hit=%v err=%v", hit, err)
	}

	detail, _ := json.Marshal(map[string]string{"method": "GET", "path": "/oob/" + token})
	if err := d.RecordOOBInteraction(ctx, token, OOBKindHTTP, "203.0.113.9", detail); err != nil {
		t.Fatal(err)
	}
	hit, err := d.OOBTokenHit(ctx, token)
	if err != nil || !hit {
		t.Fatalf("post-hit: hit=%v err=%v", hit, err)
	}

	// Unbound until BindOOBTokenTask; a second token must not match.
	if hit, _ := d.OOBTokenHit(ctx, "artex-oob-ffffffffffffffffffff"); hit {
		t.Fatal("different token reported a hit")
	}
	rows, err := d.OOBInteractionsForToken(ctx, token, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("list by token: n=%d err=%v", len(rows), err)
	}
	if rows[0].TaskID != nil {
		t.Fatalf("expected unbound row, got task_id=%v", *rows[0].TaskID)
	}

	tk, err := d.CreateTask("oob bind", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	if err := d.BindOOBTokenTask(ctx, token, tk.ID); err != nil {
		t.Fatal(err)
	}
	bound, err := d.OOBInteractionsForTask(ctx, tk.ID, 10)
	if err != nil || len(bound) != 1 {
		t.Fatalf("list by task: n=%d err=%v", len(bound), err)
	}
	if bound[0].Kind != OOBKindHTTP || bound[0].Source != "203.0.113.9" {
		t.Fatalf("unexpected row: %+v", bound[0])
	}
}
