package server

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

func TestSpawnTaskOwnershipFromConversation(t *testing.T) {
	g := newGateServer(t)
	for _, tc := range []struct {
		name   string
		member bool
	}{
		{name: "member", member: true},
		{name: "administrator", member: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var owner *int64
			var convProfile *int64
			token := g.token
			desc := fmt.Sprintf("conversation-owned child %d", time.Now().UnixNano())
			in, _ := json.Marshal(map[string]any{"description": desc, "goal": gateTestGoal})
			stub := agent.NewChatAgent(&toolCallProvider{tool: "spawn_task", input: string(in)}, "test-model", g.m.dir, nil, 10000)
			if tc.member {
				userName := fmt.Sprintf("member-%d", time.Now().UnixNano())
				u, err := g.m.pg.CreateUser(userName, tc.name, "", "", db.RoleMember, db.StatusActive, "")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _, _ = g.m.pg.Exec(`DELETE FROM users WHERE id=$1`, u.ID) })
				owner = &u.ID
				token, err = signUserToken(g.s.jwtKey, u)
				if err != nil {
					t.Fatal(err)
				}
				profileID, err := g.m.pg.SaveProfile(&db.LLMProfile{
					Name:        "member-chat-test",
					Format:      "ollama",
					Model:       "test-model",
					OwnerUserID: owner,
				})
				if err != nil {
					t.Fatal(err)
				}
				convProfile = &profileID
				g.s.profMu.Lock()
				g.s.profChatAgents[profileID] = stub
				g.s.profMu.Unlock()
				t.Cleanup(func() {
					g.s.profMu.Lock()
					delete(g.s.profChatAgents, profileID)
					g.s.profMu.Unlock()
					_ = g.m.pg.DeleteProfile(profileID)
				})
			} else {
				g.s.cfgMu.Lock()
				g.s.chatAgent = stub
				g.s.cfgMu.Unlock()
			}
			conv, err := g.m.pg.CreateConversationOwned("auto", tc.name, convProfile, false, owner)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = g.m.pg.DeleteConversation(conv.ID) })
			ctx, cancel := context.WithCancelCause(intercept.WithConvID(context.Background(), conv.ID))
			g.s.runConversationTurn(ctx, cancel, conv, "spawn the child task", g.s.convBusyKey(conv.ID))

			var child *Task
			for _, task := range g.m.List() {
				if task.Description == desc {
					child = task
					break
				}
			}
			if child == nil {
				t.Fatal("the model's spawn_task call created no task")
			}
			g.cleanupTask(t, child.ID)
			if tc.member {
				if child.OwnerUserID == nil || *child.OwnerUserID != *owner {
					t.Fatalf("child owner = %v, want %d", child.OwnerUserID, *owner)
				}
				if child.LLMProfileID == nil || *child.LLMProfileID != *convProfile {
					t.Fatalf("child LLM profile = %v, want conversation profile %d", child.LLMProfileID, *convProfile)
				}
				if !g.s.taskRuntimeAvailable(child, "goals", "planner", "worker", "mainagent") {
					t.Fatal("member child cannot resolve its inherited conversation LLM profile")
				}
			} else if child.OwnerUserID != nil {
				t.Fatalf("administrator child owner = %v, want nil", child.OwnerUserID)
			}

			originalToken := g.token
			defer func() { g.token = originalToken }()
			g.token = token
			code, body := g.do(t, "GET", "/api/tasks", "")
			if code != 200 {
				t.Fatalf("list tasks: %d %v", code, body)
			}
			tasks, ok := body["tasks"].([]any)
			if !ok {
				t.Fatalf("list tasks response = %v", body)
			}
			found := false
			for _, raw := range tasks {
				task, _ := raw.(map[string]any)
				if task["id"] == child.ID {
					found = true
				}
			}
			if !found {
				t.Fatalf("child %s missing from task list: %v", child.ID, body)
			}
		})
	}
}
