package browserengine

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type RuntimeConfig struct {
	Enabled          bool
	NodePath         string
	PlaywrightModule string
	ExecutablePath   string
	DataDir          string
	MaxSessions      int
	ExecUID          int
	ExecGID          int
	DropPrivileges   bool
	DisplayBase      int
	IdleTimeoutMS    int
}

func ConfigFromEnv(dataDir string) RuntimeConfig {
	cfg := RuntimeConfig{
		Enabled:          envBool("ARTEX_BROWSER_ENGINE_ENABLED", true),
		NodePath:         envString("ARTEX_BROWSER_NODE", "node"),
		PlaywrightModule: envString("ARTEX_PLAYWRIGHT_MODULE", ""),
		ExecutablePath:   envString("ARTEX_BROWSER_EXECUTABLE", ""),
		DataDir:          dataDir,
		MaxSessions:      envInt("ARTEX_BROWSER_MAX_SESSIONS", 4),
		ExecUID:          envInt("ARTEX_BROWSER_EXEC_UID", 10001),
		ExecGID:          envInt("ARTEX_BROWSER_EXEC_GID", 10001),
		DropPrivileges:   envBool("ARTEX_BROWSER_DROP_PRIVILEGES", true),
		DisplayBase:      envInt("ARTEX_BROWSER_DISPLAY_BASE", 99),
		IdleTimeoutMS:    envInt("ARTEX_BROWSER_IDLE_TIMEOUT_MS", 600000),
	}
	if cfg.PlaywrightModule == "" {
		roots := []string{"/usr/local/lib/node_modules", "/usr/lib/node_modules"}
		if nodePath := strings.TrimSpace(os.Getenv("NODE_PATH")); nodePath != "" {
			roots = append(strings.Split(nodePath, string(os.PathListSeparator)), roots...)
		}
		for _, entry := range roots {
			candidate := filepath.Join(strings.TrimSpace(entry), "playwright")
			if info, err := os.Stat(filepath.Join(candidate, "package.json")); err == nil && info.Mode().IsRegular() {
				cfg.PlaywrightModule = candidate
				break
			}
		}
	}
	return cfg
}

func (c RuntimeConfig) Validate() error {
	if c.MaxSessions < 1 || c.MaxSessions > 32 {
		return fmt.Errorf("ARTEX_BROWSER_MAX_SESSIONS must be between 1 and 32")
	}
	if c.ExecUID < 0 || c.ExecGID < 0 {
		return fmt.Errorf("browser executor uid and gid must be non-negative")
	}
	if c.DisplayBase < 1 || c.DisplayBase > 900 {
		return fmt.Errorf("ARTEX_BROWSER_DISPLAY_BASE must be between 1 and 900")
	}
	if c.IdleTimeoutMS < 60000 || c.IdleTimeoutMS > 1800000 {
		return fmt.Errorf("ARTEX_BROWSER_IDLE_TIMEOUT_MS must be between 60000 and 1800000")
	}
	if strings.TrimSpace(c.DataDir) == "" {
		return fmt.Errorf("browser data directory is required")
	}
	return nil
}

func envString(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func envInt(name string, fallback int) int {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func envBool(name string, fallback bool) bool {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return fallback
	}
	return parsed
}
