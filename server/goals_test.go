package server

import (
	"context"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func TestCreateGoalsNilTask(t *testing.T) {
	if got := (&Server{}).createGoals(context.Background(), nil, nil); len(got) != 0 {
		t.Fatalf("nil task produced goals: %+v", got)
	}
}

func TestLaunchTaskReturnsBeforeSeedCompletes(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	tx, err := g.m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	// Hold the asset mutation lock so seed cannot finish before launchTask returns.
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(7337741003)`); err != nil {
		t.Fatal(err)
	}
	returned := make(chan struct{})
	go func() {
		g.s.launchTask(task, "https://seed-blocked.example", false)
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("launchTask blocked the caller on asset seeding")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for g.s.engine.inflightCount(task.ID) > 0 {
		if time.Now().After(deadline) {
			t.Fatal("background task launch did not finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestLaunchTaskKeepsPauseRequestedDuringSeed(t *testing.T) {
	runCtx, cancel := context.WithCancel(context.Background())
	g := newGateServerWithContext(t, runCtx)
	task := g.newTask(t, db.TaskCreateOptions{})
	t.Cleanup(cancel)
	tx, err := g.m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(7337741003)`); err != nil {
		t.Fatal(err)
	}
	returned := make(chan struct{})
	go func() {
		g.s.launchTask(task, "https://pause-during-seed.example", false)
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("launchTask blocked the caller on asset seeding")
	}
	if _, err := g.s.applyTaskControl(task, "pause"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for g.s.engine.inflightCount(task.ID) > 0 {
		if time.Now().After(deadline) {
			t.Fatal("background task launch did not finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
	lifecycle := task.lifecycleSnapshot()
	if !lifecycle.Paused || lifecycle.Queued {
		t.Fatalf("pause was not preserved: paused=%v queued=%v", lifecycle.Paused, lifecycle.Queued)
	}
	if g.s.engine.Started(task.ID) {
		t.Fatal("paused task engine started after seed completed")
	}
}

type blockingGoalProvider struct{}

func (blockingGoalProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		<-ctx.Done()
		yield(llm.StreamEvent{}, ctx.Err())
	}
}

func (blockingGoalProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	<-ctx.Done()
	return llm.Message{}, "", llm.Usage{}, ctx.Err()
}

func TestGoalDecompositionTimeoutStartsEngineWithRawGoal(t *testing.T) {
	runCtx, cancel := context.WithCancel(context.Background())
	g := newGateServerWithContext(t, runCtx)
	task := g.newTask(t, db.TaskCreateOptions{})
	t.Cleanup(cancel)
	g.s.cfgMu.Lock()
	g.s.llmOn = true
	g.s.llmProv = blockingGoalProvider{}
	g.s.llmCfg = agent.Config{Stream: true}
	g.s.cfgMu.Unlock()

	var previous int
	if err := g.m.pg.QueryRow(`SELECT run_seconds FROM agents WHERE key='goals'`).Scan(&previous); err != nil {
		t.Fatal(err)
	}
	if _, err := g.m.pg.Exec(`UPDATE agents SET run_seconds=1 WHERE key='goals'`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = g.m.pg.Exec(`UPDATE agents SET run_seconds=$1 WHERE key='goals'`, previous) })

	finished := make(chan struct{})
	go func() {
		g.s.startTaskEngine(task)
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("goal decomposition timeout did not release the task engine")
	}
	if !g.s.engine.Started(task.ID) {
		t.Fatal("engine did not start after goal decomposition timed out")
	}
	nodes, err := task.Store.ListByKind(db.KindGoal, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range nodes {
		if strings.Contains(string(node.Payload), task.Goal) {
			return
		}
	}
	t.Fatal("raw task goal fallback was not persisted")
}
