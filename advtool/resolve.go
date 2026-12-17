package advtool

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Resolved is a tool plus the concrete paths found on this machine.
type Resolved struct {
	Tool       Tool
	BinaryPath string
	Assets     map[string]string
}

// Resolve finds the binary and asset directories. Config values win over
// environment variables, which win over the image defaults.
func Resolve(t Tool, cfg map[string]string) Resolved {
	r := Resolved{Tool: t, Assets: map[string]string{}}
	if p := strings.TrimSpace(cfg["binary_path"]); p != "" {
		r.BinaryPath = p
	} else if env := os.Getenv(t.EnvBin); env != "" {
		r.BinaryPath = env
	} else if t.Binary != "" {
		if p, err := exec.LookPath(t.Binary); err == nil {
			r.BinaryPath = p
		}
	}
	if r.BinaryPath == "" {
		for _, p := range t.DefaultPaths {
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				r.BinaryPath = p
				break
			}
		}
	}
	for _, a := range t.AssetDirs {
		p := ""
		if a.ConfigKey != "" {
			p = strings.TrimSpace(cfg[a.ConfigKey])
		}
		if p == "" && a.Env != "" {
			p = os.Getenv(a.Env)
		}
		if p == "" {
			p = a.DefaultPath
		}
		r.Assets[a.Key] = p
	}
	return r
}

// AssetStatus is one asset directory's state.
type AssetStatus struct {
	Key       string `json:"key"`
	Label     string `json:"label"`
	Path      string `json:"path"`
	Available bool   `json:"available"`
	Entries   int    `json:"entries,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Health is the result of a health probe. VersionSource says whether Version was
// read from the running binary ("reported") or comes from the pinned build
// metadata ("pinned" / "file").
type Health struct {
	ToolID        string        `json:"tool_id"`
	Available     bool          `json:"available"`
	Binary        string        `json:"binary,omitempty"`
	BinaryPath    string        `json:"binary_path,omitempty"`
	Version       string        `json:"version,omitempty"`
	VersionSource string        `json:"version_source,omitempty"`
	Assets        []AssetStatus `json:"assets,omitempty"`
	Capabilities  []string      `json:"capabilities,omitempty"`
	// Notes are informational statements about a healthy tool (install
	// provenance, authorization model). Limitations are genuine caveats of the
	// current runtime (missing privileges, missing assets).
	Notes       []string  `json:"notes,omitempty"`
	Limitations []string  `json:"limitations,omitempty"`
	Error       string    `json:"error,omitempty"`
	CheckedAt   time.Time `json:"checked_at"`
}

var semverRe = regexp.MustCompile(`v?[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[-+][0-9A-Za-z.]+)?`)

// CheckHealth probes one tool: binary presence, version, asset directories and
// the runtime privilege needed by privileged operations.
func CheckHealth(ctx context.Context, id string, cfg map[string]string) Health {
	t, ok := Find(id)
	if !ok {
		return Health{ToolID: id, Error: UnknownToolMessage(id), CheckedAt: time.Now().UTC()}
	}
	if id == "browser" {
		return checkBrowserHealth(ctx, t)
	}
	r := Resolve(t, cfg)
	h := Health{
		ToolID: id, Binary: t.Binary, BinaryPath: r.BinaryPath,
		Version: t.PinnedVersion, VersionSource: "pinned",
		CheckedAt: time.Now().UTC(),
		Notes:     append([]string(nil), t.Notes...),
	}
	needBinary := t.Binary != ""
	for _, a := range t.AssetDirs {
		st := assetStatus(a, r.Assets[a.Key])
		h.Assets = append(h.Assets, st)
	}
	if needBinary && r.BinaryPath == "" {
		h.Available = false
		h.Error = "the executable " + t.Binary + " was not found (checked PATH and the configured path)"
		return h
	}
	if v := readVersionFile(t.VersionFile); v != "" {
		h.Version = v
		h.VersionSource = "file"
	}
	if r.BinaryPath != "" && len(t.VersionArgs) > 0 {
		if out, err := runVersion(ctx, r.BinaryPath, t.VersionArgs); err == nil {
			if v := extractVersion(out); v != "" {
				h.Version = v
				h.VersionSource = "reported"
			}
			h.Available = true
		} else if h.VersionSource != "file" {
			h.Error = "version probe failed: " + truncate(err.Error(), 300)
		}
	}
	if t.ID == "masscan" {
		if HasCapNetRaw() {
			h.Capabilities = append(h.Capabilities, "raw_sockets")
		} else {
			h.Limitations = append(h.Limitations, "CAP_NET_RAW is not available: port scanning will return privilege_required. Use nmap -sT instead.")
		}
	}
	if t.ID == "hydra" {
		h.Notes = append(h.Notes, "authorization-gated operation: agent and campaign runs are auto-authorized while autonomous execution is enabled, dashboard runs need the explicit authorization switch.")
	}
	allAssets := true
	for _, a := range h.Assets {
		if !a.Available {
			allAssets = false
		}
	}
	h.Available = (r.BinaryPath != "" || t.Binary == "") && allAssets && h.Error == ""
	if !h.Available && h.Error == "" && !allAssets {
		h.Error = "one or more required asset directories are unavailable"
	}
	return h
}

func assetStatus(a AssetDir, path string) AssetStatus {
	st := AssetStatus{Key: a.Key, Label: a.Label, Path: path}
	if path == "" {
		st.Error = "not configured"
		return st
	}
	fi, err := os.Stat(path)
	if err != nil || !fi.IsDir() {
		st.Error = "directory is missing or not readable"
		return st
	}
	st.Available = true
	entries, err := os.ReadDir(path)
	if err == nil {
		st.Entries = len(entries)
	}
	return st
}

func runVersion(ctx context.Context, bin string, args []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.WaitDelay = 3 * time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return "", errors.New("timed out")
	}
	// Some tools print useful version text and still exit non-zero.
	if len(out) == 0 && err != nil {
		return "", err
	}
	return string(out), nil
}

func extractVersion(out string) string {
	if m := semverRe.FindString(out); m != "" {
		return m
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return truncate(line, 120)
		}
	}
	return ""
}

func readVersionFile(path string) string {
	if path == "" {
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return truncate(strings.TrimSpace(string(b)), 120)
}

// HasCapNetRaw reports whether this process may open raw sockets: Linux checks
// the effective capability set; other platforms report false (the Windows agent
// runs unprivileged).
func HasCapNetRaw() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		hex := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
		v, err := strconv.ParseUint(hex, 16, 64)
		if err != nil {
			return false
		}
		return v&(1<<13) != 0
	}
	return false
}

// AssetDirByName returns the resolved directory for an asset key.
func (r Resolved) AssetDirByName(key string) string {
	return filepath.Clean(r.Assets[key])
}
