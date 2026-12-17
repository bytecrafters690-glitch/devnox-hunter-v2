package agent

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

const browserPentestToolName = "browser_pentest"

func (t *ToolSet) browserPentestTool() actool.CoreTool {
	desc := "Run a bounded autonomous Playwright/Chromium assessment against one authorized HTTP(S) origin. " +
		"Use this for rendered-page discovery, navigation, safe link interaction, security-header/cookie/form checks, reflection candidates, screenshots and live session evidence. " +
		"The exact origin must pass the task target gate. Headless is the default; visible mode requires Xvfb. " +
		"Autonomous execution and tool execution must be enabled. The call waits for the bounded campaign and returns redacted structured observations plus session/artifact references. " +
		"It never evaluates arbitrary JavaScript, submits destructive forms, creates findings, or claims a vulnerability is verified. Review candidates, use report_finding for a supported issue, and use verify_finding for deterministic validation. " +
		"For HTTP-compatible findings, bind real request/response proof through the existing traffic tools when available."
	boundedInt := func(desc string, min, max int) map[string]any {
		return map[string]any{"type": "integer", "minimum": min, "maximum": max, "description": desc}
	}
	schema := obj(map[string]any{
		"target_url":          str("Absolute http(s) URL; its exact origin must be authorized for this task."),
		"mode":                map[string]any{"type": "string", "enum": []any{"headless", "visible"}, "description": "headless (default) or visible through Xvfb"},
		"max_pages":           boundedInt("Maximum pages (1-100, default 20).", 1, 100),
		"max_actions":         boundedInt("Maximum interactions (1-1000, default 100).", 1, 1000),
		"max_minutes":         boundedInt("Campaign time limit (1-120, default 10).", 1, 120),
		"action_delay_ms":     boundedInt("Delay between interactions (0-5000, default 100).", 0, 5000),
		"viewport_width":      boundedInt("Viewport width (320-1920, default 1280).", 320, 1920),
		"viewport_height":     boundedInt("Viewport height (240-1080, default 800).", 240, 1080),
		"checks":              map[string]any{"type": "array", "description": "Optional checks; omit for all.", "items": map[string]any{"type": "string", "enum": []any{"headers", "cookies", "forms", "reflection"}}, "maxItems": 4},
		"user_agent":          str("Optional bounded User-Agent override."),
		"ignore_https_errors": map[string]any{"type": "boolean", "description": "Allow invalid TLS certificates for this authorized assessment."},
	}, "target_url")
	return writeTool(browserPentestToolName, desc, schema, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.advRunner == nil {
			return actool.Errorf("browser_pentest is unavailable in this agent context: the host did not wire the advanced-tool runner"), nil
		}
		if t.taskID <= 0 {
			return actool.Errorf("browser_pentest needs a task context"), nil
		}
		decoder := json.NewDecoder(strings.NewReader(string(in)))
		decoder.DisallowUnknownFields()
		var typed struct {
			TargetURL         string   `json:"target_url"`
			Mode              string   `json:"mode,omitempty"`
			MaxPages          int      `json:"max_pages,omitempty"`
			MaxActions        int      `json:"max_actions,omitempty"`
			MaxMinutes        int      `json:"max_minutes,omitempty"`
			ActionDelayMS     int      `json:"action_delay_ms,omitempty"`
			ViewportWidth     int      `json:"viewport_width,omitempty"`
			ViewportHeight    int      `json:"viewport_height,omitempty"`
			Checks            []string `json:"checks,omitempty"`
			UserAgent         string   `json:"user_agent,omitempty"`
			IgnoreHTTPSErrors bool     `json:"ignore_https_errors,omitempty"`
		}
		if err := decoder.Decode(&typed); err != nil {
			return actool.Errorf("browser_pentest: invalid input: " + err.Error()), nil
		}
		if strings.TrimSpace(typed.TargetURL) == "" {
			return actool.Errorf("browser_pentest: target_url is required"), nil
		}
		raw, err := json.Marshal(typed)
		if err != nil {
			return actool.Errorf("browser_pentest: encode input: " + err.Error()), nil
		}
		result, err := t.advRunner.RunAdvancedTool(ctx, t.taskID, "browser", "run", raw)
		if err != nil {
			return actool.Errorf("browser_pentest: " + err.Error()), nil
		}
		return jsonResult(result)
	})
}
