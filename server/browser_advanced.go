package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"

	"github.com/Autumn-27/artex/advtool"
	"github.com/Autumn-27/artex/browserengine"
	"github.com/Autumn-27/artex/db"
)

type browserAdvancedInput struct {
	TargetURL         string   `json:"target_url"`
	Mode              string   `json:"mode"`
	MaxPages          int      `json:"max_pages"`
	MaxActions        int      `json:"max_actions"`
	MaxMinutes        int      `json:"max_minutes"`
	ActionDelayMS     int      `json:"action_delay_ms"`
	ViewportWidth     int      `json:"viewport_width"`
	ViewportHeight    int      `json:"viewport_height"`
	Checks            []string `json:"checks"`
	UserAgent         string   `json:"user_agent"`
	IgnoreHTTPSErrors bool     `json:"ignore_https_errors"`
}

func (s *Server) advancedBrowserDelegate(ctx context.Context, t *Task, input json.RawMessage) (map[string]any, error) {
	if t == nil {
		return nil, errors.New("browser assessments require a task")
	}
	var in browserAdvancedInput
	if err := json.Unmarshal(input, &in); err != nil {
		return nil, errors.New("invalid browser input")
	}
	if reason, err := gatePrecheck(ctx, t, "advanced_tool:browser", in.TargetURL); err != nil {
		return nil, err
	} else if reason != "" {
		return nil, errors.New(reason)
	}
	manager, err := s.browserManager()
	if err != nil {
		return nil, err
	}
	mode := browserengine.Mode(in.Mode)
	if mode == "" {
		mode = browserengine.ModeHeadless
	}
	if mode == browserengine.ModeVisible && !s.browserCapabilities().VisibleSupported {
		return nil, errors.New("visible mode requires Xvfb on the server")
	}
	ownerID := int64(db.LegacyAdminUserID)
	if t.OwnerUserID != nil {
		ownerID = *t.OwnerUserID
	}
	session, err := manager.Start(ctx, strconv.FormatInt(ownerID, 10), browserengine.StartRequest{
		TaskID: t.ID, TargetURL: in.TargetURL, Authorize: true, Mode: mode,
		MaxPages: in.MaxPages, MaxActions: in.MaxActions, MaxMinutes: in.MaxMinutes,
		ActionDelayMS: in.ActionDelayMS, ViewportWidth: in.ViewportWidth,
		ViewportHeight: in.ViewportHeight, Checks: in.Checks, UserAgent: in.UserAgent,
		IgnoreHTTPSErrors: in.IgnoreHTTPSErrors,
	})
	if err != nil {
		return nil, err
	}
	events, err := manager.Subscribe(session.ID)
	if err != nil {
		final, getErr := manager.GetSession(session.ID)
		if getErr == nil && browserSessionTerminal(final.Status) {
			return advancedBrowserResult(t, manager, final, ctx.Err())
		}
		_ = manager.Stop(session.ID, "operator")
		return nil, err
	}
	defer manager.Unsubscribe(session.ID, events)
	watchDone := make(chan struct{})
	defer close(watchDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = manager.Stop(session.ID, "operator")
		case <-watchDone:
		}
	}()

	current, getErr := manager.GetSession(session.ID)
	if getErr != nil {
		_ = manager.Stop(session.ID, "operator")
		return nil, getErr
	}
	if !browserSessionTerminal(current.Status) {
		stopRequested := false
		for event := range events {
			switch event.Type {
			case "campaign_completed", "campaign_failed":
				stopRequested = true
				_ = manager.Stop(session.ID, "operator")
			}
			if stopRequested && event.Type == "finished" {
				break
			}
		}
	} else {
		_ = manager.Stop(session.ID, "operator")
	}

	final, getErr := manager.GetSession(session.ID)
	if getErr != nil {
		return nil, getErr
	}
	return advancedBrowserResult(t, manager, final, ctx.Err())
}

func browserSessionTerminal(status browserengine.Status) bool {
	switch status {
	case browserengine.StatusCompleted, browserengine.StatusFailed, browserengine.StatusCancelled, browserengine.StatusInterrupted:
		return true
	default:
		return false
	}
}

func advancedBrowserResult(t *Task, manager *browserengine.Manager, final browserengine.Session, contextErr error) (map[string]any, error) {
	status := advtool.StatusCompleted
	switch final.Status {
	case browserengine.StatusCancelled:
		status = advtool.StatusCancelled
	case browserengine.StatusFailed, browserengine.StatusInterrupted:
		status = advtool.StatusFailed
	case browserengine.StatusCompleted:
		status = advtool.StatusCompleted
	default:
		status = advtool.StatusFailed
	}
	observations := make([]any, 0, 256)
	history, historyErr := manager.Events(final.ID, 0, 2000)
	if historyErr != nil {
		return nil, historyErr
	}
	for _, event := range history {
		switch event.Type {
		case "page", "navigation_completed", "interaction", "check", "finding", "artifact", "scope_blocked", "popup_opened", "dialog", "download_blocked", "page_failed", "budget_exhausted", "mode_changed":
			observations = append(observations, browserPublicEvent(event))
			if len(observations) >= 400 {
				break
			}
		}
	}
	summary := map[string]any{
		"status":                status,
		"session_id":            final.ID,
		"target_url":            redactBrowserURL(final.TargetURL),
		"mode":                  final.Mode,
		"pages":                 final.Summary.Pages,
		"actions":               final.Summary.Actions,
		"candidates":            final.Summary.Candidates,
		"verified_observations": final.Summary.VerifiedObservations,
		"verified_findings":     0,
		"artifacts":             final.Summary.Artifacts,
		"observation_count":     len(observations),
		"observations":          observations,
		"live_view":             "/function/tasks/detail?id=" + url.QueryEscape(t.ID) + "&tab=browser&session=" + url.QueryEscape(final.ID),
	}
	if status != advtool.StatusCompleted {
		message := final.Error
		if message == "" {
			message = "browser assessment ended as " + string(final.Status)
		}
		summary["error"] = sanitizeBrowserText(message)
	}
	if contextErr != nil {
		summary["status"] = advtool.StatusCancelled
		summary["error"] = "cancelled"
	}
	return summary, nil
}
