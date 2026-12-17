package advtool

import (
	"context"
	"time"

	"github.com/Autumn-27/artex/browserengine"
)

func checkBrowserHealth(ctx context.Context, t Tool) Health {
	status := browserengine.InspectRuntime(browserengine.ConfigFromEnv(""))
	h := Health{
		ToolID: t.ID, Available: status.HeadlessReady, Version: t.PinnedVersion,
		VersionSource: "pinned", CheckedAt: time.Now().UTC(), Notes: append([]string(nil), t.Notes...),
	}
	if status.NodeAvailable {
		h.Capabilities = append(h.Capabilities, "node")
	}
	if status.PlaywrightReady {
		h.Capabilities = append(h.Capabilities, "playwright")
	}
	if status.ChromiumReady {
		h.Capabilities = append(h.Capabilities, "chromium")
	}
	if status.XvfbAvailable {
		h.Capabilities = append(h.Capabilities, "visible_mode")
	} else {
		h.Limitations = append(h.Limitations, "Xvfb is unavailable: visible mode will be refused; headless mode remains available.")
	}
	h.Error = status.Detail
	if err := ctx.Err(); err != nil {
		h.Available = false
		h.Error = err.Error()
	}
	return h
}
