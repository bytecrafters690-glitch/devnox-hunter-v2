package browserengine

import (
	"os"
	"path/filepath"
	"testing"
)

func isolateRuntimeStatusTestEnv(t *testing.T) (pathDir, homeDir, browsersDir string) {
	t.Helper()
	pathDir = t.TempDir()
	homeDir = t.TempDir()
	browsersDir = t.TempDir()
	t.Setenv("PATH", pathDir)
	t.Setenv("HOME", homeDir)
	t.Setenv("PLAYWRIGHT_BROWSERS_PATH", browsersDir)
	return pathDir, homeDir, browsersDir
}

func writeRuntimeStatusTestFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create test file directory: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("write test file: %v", err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("set test file mode: %v", err)
	}
}

func runtimeStatusTestExecutable(t *testing.T, path string) string {
	t.Helper()
	writeRuntimeStatusTestFile(t, path, "#!/bin/sh\nexit 0\n", 0o755)
	return path
}

func runtimeStatusTestPlaywright(t *testing.T, root string) string {
	t.Helper()
	module := filepath.Join(root, "playwright")
	writeRuntimeStatusTestFile(t, filepath.Join(module, "package.json"), `{"name":"playwright"}`, 0o600)
	return module
}

func runtimeStatusTestCachedChromium(t *testing.T, root string) string {
	t.Helper()
	return runtimeStatusTestExecutable(t, filepath.Join(root, "chromium-123.0.0", "chrome-linux64", "chrome"))
}

func runtimeStatusTestReadyConfig(t *testing.T) RuntimeConfig {
	t.Helper()
	root := t.TempDir()
	return RuntimeConfig{
		Enabled:          true,
		NodePath:         runtimeStatusTestExecutable(t, filepath.Join(root, "node")),
		PlaywrightModule: runtimeStatusTestPlaywright(t, filepath.Join(root, "node_modules")),
		ExecutablePath:   runtimeStatusTestExecutable(t, filepath.Join(root, "configured-chromium")),
		DataDir:          filepath.Join(root, "browser-data"),
		MaxSessions:      4,
		ExecUID:          10001,
		ExecGID:          10001,
		DropPrivileges:   true,
		DisplayBase:      99,
		IdleTimeoutMS:    600000,
	}
}

func runtimeStatusTestReadyStatus(cfg RuntimeConfig, chromiumPath string) RuntimeStatus {
	return RuntimeStatus{
		Enabled:          true,
		NodeAvailable:    true,
		PlaywrightReady:  true,
		ChromiumReady:    true,
		HeadlessReady:    true,
		NodePath:         cfg.NodePath,
		PlaywrightModule: cfg.PlaywrightModule,
		ChromiumPath:     chromiumPath,
	}
}

func assertRuntimeStatusTestEqual(t *testing.T, got, want RuntimeStatus) {
	t.Helper()
	if got != want {
		t.Fatalf("InspectRuntime() = %+v, want %+v", got, want)
	}
}

func TestInspectRuntimeDisabled(t *testing.T) {
	isolateRuntimeStatusTestEnv(t)
	cfg := runtimeStatusTestReadyConfig(t)
	cfg.Enabled = false

	want := runtimeStatusTestReadyStatus(cfg, cfg.ExecutablePath)
	want.Enabled = false
	want.HeadlessReady = false
	want.Detail = "the browser engine is disabled"
	assertRuntimeStatusTestEqual(t, InspectRuntime(cfg), want)
}

func TestInspectRuntimeMissingPrerequisites(t *testing.T) {
	for _, test := range []struct {
		name            string
		mutate          func(*testing.T, *RuntimeConfig)
		nodeAvailable   bool
		playwrightReady bool
		chromiumReady   bool
		wantDetail      string
	}{
		{
			name: "missing node",
			mutate: func(t *testing.T, cfg *RuntimeConfig) {
				cfg.NodePath = filepath.Join(t.TempDir(), "missing-node")
			},
			playwrightReady: true,
			chromiumReady:   true,
			wantDetail:      "Node.js was not found",
		},
		{
			name: "missing Playwright",
			mutate: func(t *testing.T, cfg *RuntimeConfig) {
				cfg.PlaywrightModule = filepath.Join(t.TempDir(), "missing-playwright")
			},
			nodeAvailable: true,
			chromiumReady: true,
			wantDetail:    "the Playwright Node module was not found",
		},
		{
			name: "missing Chromium",
			mutate: func(t *testing.T, cfg *RuntimeConfig) {
				cfg.ExecutablePath = filepath.Join(t.TempDir(), "missing-chromium")
			},
			nodeAvailable:   true,
			playwrightReady: true,
			wantDetail:      "Chromium was not found",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			isolateRuntimeStatusTestEnv(t)
			cfg := runtimeStatusTestReadyConfig(t)
			test.mutate(t, &cfg)

			want := RuntimeStatus{
				Enabled:          true,
				NodeAvailable:    test.nodeAvailable,
				PlaywrightReady:  test.playwrightReady,
				ChromiumReady:    test.chromiumReady,
				HeadlessReady:    false,
				Detail:           test.wantDetail,
				PlaywrightModule: cfg.PlaywrightModule,
			}
			if test.nodeAvailable {
				want.NodePath = cfg.NodePath
			}
			if test.chromiumReady {
				want.ChromiumPath = cfg.ExecutablePath
			}
			assertRuntimeStatusTestEqual(t, InspectRuntime(cfg), want)
		})
	}
}

func TestInspectRuntimeConfiguredExecutable(t *testing.T) {
	pathDir, _, browsersDir := isolateRuntimeStatusTestEnv(t)
	cfg := runtimeStatusTestReadyConfig(t)
	runtimeStatusTestExecutable(t, filepath.Join(pathDir, "chromium"))
	runtimeStatusTestCachedChromium(t, browsersDir)

	assertRuntimeStatusTestEqual(t, InspectRuntime(cfg), runtimeStatusTestReadyStatus(cfg, cfg.ExecutablePath))
}

func TestInspectRuntimeChromiumPATHDiscovery(t *testing.T) {
	for _, test := range []struct {
		name        string
		executables []string
		want        string
	}{
		{
			name:        "chromium",
			executables: []string{"chromium"},
			want:        "chromium",
		},
		{
			name:        "chromium-browser fallback",
			executables: []string{"chromium-browser"},
			want:        "chromium-browser",
		},
		{
			name:        "chromium preferred",
			executables: []string{"chromium-browser", "chromium"},
			want:        "chromium",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, _, browsersDir := isolateRuntimeStatusTestEnv(t)
			cfg := runtimeStatusTestReadyConfig(t)
			cfg.ExecutablePath = ""
			binDir := t.TempDir()
			for _, name := range test.executables {
				runtimeStatusTestExecutable(t, filepath.Join(binDir, name))
			}
			t.Setenv("PATH", binDir)
			// A PATH executable must take precedence over a cached browser.
			runtimeStatusTestCachedChromium(t, browsersDir)

			wantChromium := filepath.Join(binDir, test.want)
			assertRuntimeStatusTestEqual(t, InspectRuntime(cfg), runtimeStatusTestReadyStatus(cfg, wantChromium))
		})
	}
}

func TestInspectRuntimePlaywrightBrowsersPathDiscovery(t *testing.T) {
	for _, test := range []struct {
		name          string
		envCandidate  bool
		homeCandidate bool
	}{
		{name: "PLAYWRIGHT_BROWSERS_PATH", envCandidate: true},
		{name: "home cache fallback", homeCandidate: true},
		{name: "PLAYWRIGHT_BROWSERS_PATH precedes home cache", envCandidate: true, homeCandidate: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, homeDir, browsersDir := isolateRuntimeStatusTestEnv(t)
			cfg := runtimeStatusTestReadyConfig(t)
			cfg.ExecutablePath = ""

			var wantChromium string
			if test.homeCandidate {
				wantChromium = runtimeStatusTestCachedChromium(t, filepath.Join(homeDir, ".cache", "ms-playwright"))
			}
			if test.envCandidate {
				wantChromium = runtimeStatusTestCachedChromium(t, browsersDir)
			}

			assertRuntimeStatusTestEqual(t, InspectRuntime(cfg), runtimeStatusTestReadyStatus(cfg, wantChromium))
		})
	}
}

func TestInspectRuntimeXvfbDetection(t *testing.T) {
	for _, test := range []struct {
		name      string
		available bool
	}{
		{name: "absent", available: false},
		{name: "present", available: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			pathDir, _, _ := isolateRuntimeStatusTestEnv(t)
			cfg := runtimeStatusTestReadyConfig(t)
			if test.available {
				runtimeStatusTestExecutable(t, filepath.Join(pathDir, "Xvfb"))
			}

			want := runtimeStatusTestReadyStatus(cfg, cfg.ExecutablePath)
			want.XvfbAvailable = test.available
			assertRuntimeStatusTestEqual(t, InspectRuntime(cfg), want)
		})
	}
}
