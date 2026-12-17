package browserengine

import (
	"context"
	"encoding/json"
	"time"
)

type Mode string

const (
	ModeHeadless Mode = "headless"
	ModeVisible  Mode = "visible"
)

type Status string

const (
	StatusStarting    Status = "starting"
	StatusRunning     Status = "running"
	StatusCompleted   Status = "completed"
	StatusFailed      Status = "failed"
	StatusCancelled   Status = "cancelled"
	StatusInterrupted Status = "interrupted"
)

type Config struct {
	TargetURL         string   `json:"targetUrl"`
	Mode              Mode     `json:"mode"`
	MaxPages          int      `json:"maxPages"`
	MaxActions        int      `json:"maxActions"`
	MaxMinutes        int      `json:"maxMinutes"`
	ActionDelayMS     int      `json:"actionDelayMs"`
	IdleTimeoutMS     int      `json:"idleTimeoutMs"`
	ViewportWidth     int      `json:"viewportWidth"`
	ViewportHeight    int      `json:"viewportHeight"`
	Checks            []string `json:"checks"`
	UserAgent         string   `json:"userAgent,omitempty"`
	IgnoreHTTPSErrors bool     `json:"ignoreHttpErrors"`
	ExecutablePath    string   `json:"executablePath,omitempty"`
	ArtifactDir       string   `json:"artifactDir,omitempty"`
}

type Summary struct {
	Pages                int `json:"pages"`
	Actions              int `json:"actions"`
	Candidates           int `json:"candidates"`
	VerifiedObservations int `json:"verifiedObservations"`
	Artifacts            int `json:"artifacts"`
}

type Session struct {
	ID           string     `json:"id"`
	TaskID       string     `json:"taskId,omitempty"`
	UserID       string     `json:"userId"`
	TargetURL    string     `json:"targetUrl"`
	Mode         Mode       `json:"mode"`
	Status       Status     `json:"status"`
	Phase        string     `json:"phase"`
	CurrentURL   string     `json:"currentUrl,omitempty"`
	CurrentTitle string     `json:"currentTitle,omitempty"`
	Config       Config     `json:"config"`
	Summary      Summary    `json:"summary"`
	Error        string     `json:"error,omitempty"`
	CreatedAt    time.Time  `json:"createdAt"`
	UpdatedAt    time.Time  `json:"updatedAt"`
	StartedAt    *time.Time `json:"startedAt,omitempty"`
	FinishedAt   *time.Time `json:"finishedAt,omitempty"`
}

type StartRequest struct {
	TaskID            string   `json:"taskId,omitempty"`
	TargetURL         string   `json:"targetUrl"`
	Authorize         bool     `json:"authorize,omitempty"`
	Mode              Mode     `json:"mode"`
	MaxPages          int      `json:"maxPages"`
	MaxActions        int      `json:"maxActions"`
	MaxMinutes        int      `json:"maxMinutes"`
	ActionDelayMS     int      `json:"actionDelayMs"`
	ViewportWidth     int      `json:"viewportWidth"`
	ViewportHeight    int      `json:"viewportHeight"`
	Checks            []string `json:"checks"`
	UserAgent         string   `json:"userAgent,omitempty"`
	IgnoreHTTPSErrors bool     `json:"ignoreHttpErrors"`
}

type Action struct {
	Kind     string `json:"kind"`
	URL      string `json:"url,omitempty"`
	Selector string `json:"selector,omitempty"`
	Value    string `json:"value,omitempty"`
	Label    string `json:"label,omitempty"`
}

type Command struct {
	ID     string `json:"id,omitempty"`
	Type   string `json:"type"`
	Mode   Mode   `json:"mode,omitempty"`
	Action Action `json:"action,omitempty"`
	Config Config `json:"config,omitempty"`
	Reason string `json:"reason,omitempty"`
}

type CommandResult struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	OK      bool   `json:"ok"`
	Message string `json:"message,omitempty"`
	Event   Event  `json:"event"`
}

type Event struct {
	ID        int64           `json:"id,omitempty"`
	SessionID string          `json:"sessionId"`
	Seq       uint64          `json:"seq"`
	Type      string          `json:"type"`
	Level     string          `json:"level"`
	Phase     string          `json:"phase"`
	CreatedAt time.Time       `json:"createdAt"`
	Data      json.RawMessage `json:"data"`
}

type SessionFilter struct {
	UserID string
	TaskID string
	Limit  int
}

type Repository interface {
	CreateBrowserSession(ctx context.Context, session Session) error
	UpdateBrowserSession(ctx context.Context, session Session) error
	GetBrowserSession(ctx context.Context, id string) (Session, error)
	ListBrowserSessions(ctx context.Context, filter SessionFilter) ([]Session, error)
	AddBrowserEvent(ctx context.Context, event Event) error
	ListBrowserEvents(ctx context.Context, sessionID string, after int64, limit int) ([]Event, error)
	MarkInterruptedBrowserSessions(ctx context.Context) (int64, error)
}
