package browserengine

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func clearConfigFromEnvTestEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"ARTEX_BROWSER_ENGINE_ENABLED",
		"ARTEX_BROWSER_NODE",
		"ARTEX_PLAYWRIGHT_MODULE",
		"ARTEX_BROWSER_EXECUTABLE",
		"ARTEX_BROWSER_MAX_SESSIONS",
		"ARTEX_BROWSER_EXEC_UID",
		"ARTEX_BROWSER_EXEC_GID",
		"ARTEX_BROWSER_DROP_PRIVILEGES",
		"ARTEX_BROWSER_DISPLAY_BASE",
		"ARTEX_BROWSER_IDLE_TIMEOUT_MS",
		"NODE_PATH",
	} {
		t.Setenv(name, "")
	}
}

func writeConfigFromEnvTestPlaywright(t *testing.T, root string) string {
	t.Helper()
	module := filepath.Join(root, "playwright")
	if err := os.MkdirAll(module, 0o755); err != nil {
		t.Fatalf("create Playwright module directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(module, "package.json"), []byte(`{"name":"playwright"}`), 0o600); err != nil {
		t.Fatalf("write Playwright package metadata: %v", err)
	}
	return module
}

func TestConfigFromEnvDefaults(t *testing.T) {
	clearConfigFromEnvTestEnv(t)
	// Pin module discovery to a fixture so a machine-wide Playwright install
	// cannot change the expected defaults.
	module := writeConfigFromEnvTestPlaywright(t, t.TempDir())
	t.Setenv("ARTEX_PLAYWRIGHT_MODULE", module)
	dataDir := filepath.Join(t.TempDir(), "browser-data")

	want := RuntimeConfig{
		Enabled:          true,
		NodePath:         "node",
		PlaywrightModule: module,
		ExecutablePath:   "",
		DataDir:          dataDir,
		MaxSessions:      4,
		ExecUID:          10001,
		ExecGID:          10001,
		DropPrivileges:   true,
		DisplayBase:      99,
		IdleTimeoutMS:    600000,
	}
	if got := ConfigFromEnv(dataDir); got != want {
		t.Fatalf("ConfigFromEnv() = %+v, want %+v", got, want)
	}
}

func TestConfigFromEnvEnvironmentOverrides(t *testing.T) {
	clearConfigFromEnvTestEnv(t)
	root := t.TempDir()
	writeConfigFromEnvTestPlaywright(t, root)
	t.Setenv("NODE_PATH", root)
	module := filepath.Join(t.TempDir(), "explicit-playwright")
	node := filepath.Join(t.TempDir(), "custom-node")
	executable := filepath.Join(t.TempDir(), "custom-chromium")
	t.Setenv("ARTEX_BROWSER_ENGINE_ENABLED", " false ")
	t.Setenv("ARTEX_BROWSER_NODE", " "+node+" ")
	t.Setenv("ARTEX_PLAYWRIGHT_MODULE", " "+module+" ")
	t.Setenv("ARTEX_BROWSER_EXECUTABLE", " "+executable+" ")
	t.Setenv("ARTEX_BROWSER_MAX_SESSIONS", " 12 ")
	t.Setenv("ARTEX_BROWSER_EXEC_UID", " 2002 ")
	t.Setenv("ARTEX_BROWSER_EXEC_GID", " 3003 ")
	t.Setenv("ARTEX_BROWSER_DROP_PRIVILEGES", "0")
	t.Setenv("ARTEX_BROWSER_DISPLAY_BASE", " 101 ")
	t.Setenv("ARTEX_BROWSER_IDLE_TIMEOUT_MS", " 90000 ")
	dataDir := filepath.Join(t.TempDir(), "browser-data")

	want := RuntimeConfig{
		Enabled:          false,
		NodePath:         node,
		PlaywrightModule: module,
		ExecutablePath:   executable,
		DataDir:          dataDir,
		MaxSessions:      12,
		ExecUID:          2002,
		ExecGID:          3003,
		DropPrivileges:   false,
		DisplayBase:      101,
		IdleTimeoutMS:    90000,
	}
	if got := ConfigFromEnv(dataDir); got != want {
		t.Fatalf("ConfigFromEnv() = %+v, want %+v", got, want)
	}
}

func TestConfigFromEnvInvalidEnvironmentFallsBack(t *testing.T) {
	clearConfigFromEnvTestEnv(t)
	root := t.TempDir()
	module := writeConfigFromEnvTestPlaywright(t, root)
	t.Setenv("NODE_PATH", root)
	t.Setenv("ARTEX_BROWSER_ENGINE_ENABLED", "sometimes")
	t.Setenv("ARTEX_BROWSER_NODE", " \t ")
	t.Setenv("ARTEX_PLAYWRIGHT_MODULE", " \t ")
	t.Setenv("ARTEX_BROWSER_EXECUTABLE", " \n ")
	t.Setenv("ARTEX_BROWSER_MAX_SESSIONS", "4.5")
	t.Setenv("ARTEX_BROWSER_EXEC_UID", "10001x")
	t.Setenv("ARTEX_BROWSER_EXEC_GID", "999999999999999999999999999999")
	t.Setenv("ARTEX_BROWSER_DROP_PRIVILEGES", "drop")
	t.Setenv("ARTEX_BROWSER_DISPLAY_BASE", "99.0")
	t.Setenv("ARTEX_BROWSER_IDLE_TIMEOUT_MS", "ten-minutes")
	dataDir := filepath.Join(t.TempDir(), "browser-data")

	want := RuntimeConfig{
		Enabled:          true,
		NodePath:         "node",
		PlaywrightModule: module,
		ExecutablePath:   "",
		DataDir:          dataDir,
		MaxSessions:      4,
		ExecUID:          10001,
		ExecGID:          10001,
		DropPrivileges:   true,
		DisplayBase:      99,
		IdleTimeoutMS:    600000,
	}
	if got := ConfigFromEnv(dataDir); got != want {
		t.Fatalf("ConfigFromEnv() = %+v, want fallback %+v", got, want)
	}
}

func TestConfigFromEnvDiscoversPlaywrightFromNodePath(t *testing.T) {
	t.Run("first valid module wins", func(t *testing.T) {
		clearConfigFromEnvTestEnv(t)
		root := t.TempDir()
		firstRoot := filepath.Join(root, "first")
		secondRoot := filepath.Join(root, "second")
		first := writeConfigFromEnvTestPlaywright(t, firstRoot)
		writeConfigFromEnvTestPlaywright(t, secondRoot)
		t.Setenv("NODE_PATH", strings.Join([]string{
			filepath.Join(root, "missing"),
			firstRoot,
			secondRoot,
		}, string(os.PathListSeparator)))

		if got := ConfigFromEnv(t.TempDir()).PlaywrightModule; got != first {
			t.Fatalf("PlaywrightModule = %q, want first NODE_PATH module %q", got, first)
		}
	})

	t.Run("skips non-regular package metadata", func(t *testing.T) {
		clearConfigFromEnvTestEnv(t)
		root := t.TempDir()
		invalidModule := filepath.Join(root, "invalid", "playwright")
		if err := os.MkdirAll(filepath.Join(invalidModule, "package.json"), 0o755); err != nil {
			t.Fatalf("create invalid package metadata: %v", err)
		}
		validRoot := filepath.Join(root, "valid")
		want := writeConfigFromEnvTestPlaywright(t, validRoot)
		t.Setenv("NODE_PATH", strings.Join([]string{
			filepath.Join(root, "invalid"),
			validRoot,
		}, string(os.PathListSeparator)))

		if got := ConfigFromEnv(t.TempDir()).PlaywrightModule; got != want {
			t.Fatalf("PlaywrightModule = %q, want valid NODE_PATH module %q", got, want)
		}
	})
}

func validRuntimeConfigForValidation(t *testing.T) RuntimeConfig {
	t.Helper()
	return RuntimeConfig{
		Enabled:        true,
		NodePath:       "node",
		DataDir:        t.TempDir(),
		MaxSessions:    4,
		ExecUID:        10001,
		ExecGID:        10001,
		DropPrivileges: true,
		DisplayBase:    99,
		IdleTimeoutMS:  600000,
	}
}

func TestRuntimeConfigValidateAcceptsBounds(t *testing.T) {
	lower := validRuntimeConfigForValidation(t)
	lower.MaxSessions = 1
	lower.ExecUID = 0
	lower.ExecGID = 0
	lower.DisplayBase = 1
	lower.IdleTimeoutMS = 60000

	upper := validRuntimeConfigForValidation(t)
	upper.MaxSessions = 32
	upper.DisplayBase = 900
	upper.IdleTimeoutMS = 1800000

	disabled := validRuntimeConfigForValidation(t)
	disabled.Enabled = false

	for _, test := range []struct {
		name string
		cfg  RuntimeConfig
	}{
		{name: "lower bounds", cfg: lower},
		{name: "upper bounds", cfg: upper},
		{name: "disabled", cfg: disabled},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := test.cfg.Validate(); err != nil {
				t.Fatalf("Validate() rejected valid config: %v", err)
			}
		})
	}
}

func TestRuntimeConfigValidateRejectsInvalidValues(t *testing.T) {
	for _, test := range []struct {
		name    string
		mutate  func(*RuntimeConfig)
		wantErr string
	}{
		{
			name:    "max sessions below minimum",
			mutate:  func(c *RuntimeConfig) { c.MaxSessions = 0 },
			wantErr: "ARTEX_BROWSER_MAX_SESSIONS must be between 1 and 32",
		},
		{
			name:    "max sessions above maximum",
			mutate:  func(c *RuntimeConfig) { c.MaxSessions = 33 },
			wantErr: "ARTEX_BROWSER_MAX_SESSIONS must be between 1 and 32",
		},
		{
			name:    "negative uid",
			mutate:  func(c *RuntimeConfig) { c.ExecUID = -1 },
			wantErr: "browser executor uid and gid must be non-negative",
		},
		{
			name:    "negative gid",
			mutate:  func(c *RuntimeConfig) { c.ExecGID = -1 },
			wantErr: "browser executor uid and gid must be non-negative",
		},
		{
			name:    "display below minimum",
			mutate:  func(c *RuntimeConfig) { c.DisplayBase = 0 },
			wantErr: "ARTEX_BROWSER_DISPLAY_BASE must be between 1 and 900",
		},
		{
			name:    "display above maximum",
			mutate:  func(c *RuntimeConfig) { c.DisplayBase = 901 },
			wantErr: "ARTEX_BROWSER_DISPLAY_BASE must be between 1 and 900",
		},
		{
			name:    "idle timeout below minimum",
			mutate:  func(c *RuntimeConfig) { c.IdleTimeoutMS = 59999 },
			wantErr: "ARTEX_BROWSER_IDLE_TIMEOUT_MS must be between 60000 and 1800000",
		},
		{
			name:    "idle timeout above maximum",
			mutate:  func(c *RuntimeConfig) { c.IdleTimeoutMS = 1800001 },
			wantErr: "ARTEX_BROWSER_IDLE_TIMEOUT_MS must be between 60000 and 1800000",
		},
		{
			name:    "empty data directory",
			mutate:  func(c *RuntimeConfig) { c.DataDir = "" },
			wantErr: "browser data directory is required",
		},
		{
			name:    "blank data directory",
			mutate:  func(c *RuntimeConfig) { c.DataDir = " \t\n" },
			wantErr: "browser data directory is required",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := validRuntimeConfigForValidation(t)
			test.mutate(&cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatal("Validate() accepted invalid config")
			}
			if err.Error() != test.wantErr {
				t.Fatalf("Validate() error = %q, want %q", err, test.wantErr)
			}
		})
	}
}

func TestNormalizeConfigDefaultsToHeadless(t *testing.T) {
	cfg, err := normalizeConfig(StartRequest{TargetURL: "https://example.test/", Authorize: true}, RuntimeConfig{IdleTimeoutMS: 600000})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != ModeHeadless {
		t.Fatalf("mode = %q, want headless", cfg.Mode)
	}
	if cfg.MaxPages != 20 || cfg.MaxActions != 100 || cfg.MaxMinutes != 10 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	wantChecks := []string{"headers", "cookies", "forms", "reflection"}
	if !reflect.DeepEqual(cfg.Checks, wantChecks) {
		t.Fatalf("checks = %v, want %v", cfg.Checks, wantChecks)
	}
}

func TestNormalizeConfigRejectsUnsafeTargets(t *testing.T) {
	for _, target := range []string{"file:///etc/passwd", "javascript:alert(1)", "https://user:pass@example.test/", "not-a-url"} {
		if _, err := normalizeConfig(StartRequest{TargetURL: target, Authorize: true}, RuntimeConfig{}); err == nil {
			t.Errorf("target %q was accepted", target)
		}
	}
}

func TestNormalizeConfigBoundsAndDeduplicatesChecks(t *testing.T) {
	cfg, err := normalizeConfig(StartRequest{
		TargetURL:     "http://127.0.0.1:8080/",
		Authorize:     true,
		Mode:          ModeVisible,
		MaxPages:      1000,
		MaxActions:    -1,
		ViewportWidth: 10,
		Checks:        []string{"headers", "headers", "forms"},
	}, RuntimeConfig{IdleTimeoutMS: 600000})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxPages != 100 || cfg.MaxActions != 1 || cfg.ViewportWidth != 320 {
		t.Fatalf("bounds not applied: %+v", cfg)
	}
	if !reflect.DeepEqual(cfg.Checks, []string{"headers", "forms"}) {
		t.Fatalf("checks = %v", cfg.Checks)
	}
}

func TestNormalizeConfigRequiresAuthorization(t *testing.T) {
	if _, err := normalizeConfig(StartRequest{TargetURL: "https://example.test"}, RuntimeConfig{}); err == nil {
		t.Fatal("unauthorized browser start was accepted")
	}
}

func TestNormalizeConfigRejectsUnknownModeAndCheck(t *testing.T) {
	if _, err := normalizeConfig(StartRequest{TargetURL: "https://example.test", Authorize: true, Mode: "desktop"}, RuntimeConfig{}); err == nil {
		t.Fatal("unknown mode was accepted")
	}
	if _, err := normalizeConfig(StartRequest{TargetURL: "https://example.test", Authorize: true, Checks: []string{"exploit"}}, RuntimeConfig{}); err == nil {
		t.Fatal("unknown check was accepted")
	}
}
