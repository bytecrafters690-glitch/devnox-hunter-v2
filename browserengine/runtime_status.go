package browserengine

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type RuntimeStatus struct {
	Enabled          bool   `json:"enabled"`
	NodeAvailable    bool   `json:"node_available"`
	PlaywrightReady  bool   `json:"playwright_ready"`
	ChromiumReady    bool   `json:"chromium_ready"`
	XvfbAvailable    bool   `json:"xvfb_available"`
	HeadlessReady    bool   `json:"headless_ready"`
	Detail           string `json:"detail,omitempty"`
	NodePath         string `json:"node_path,omitempty"`
	PlaywrightModule string `json:"playwright_module,omitempty"`
	ChromiumPath     string `json:"chromium_path,omitempty"`
}

func InspectRuntime(cfg RuntimeConfig) RuntimeStatus {
	status := RuntimeStatus{Enabled: cfg.Enabled, PlaywrightModule: cfg.PlaywrightModule}
	if node, err := exec.LookPath(cfg.NodePath); err == nil {
		status.NodeAvailable = true
		status.NodePath = node
	}
	if info, err := os.Stat(filepath.Join(cfg.PlaywrightModule, "package.json")); cfg.PlaywrightModule != "" && err == nil && info.Mode().IsRegular() {
		status.PlaywrightReady = true
	}
	if cfg.ExecutablePath != "" {
		if info, err := os.Stat(cfg.ExecutablePath); err == nil && info.Mode().IsRegular() {
			status.ChromiumReady = true
			status.ChromiumPath = cfg.ExecutablePath
		}
	} else if chromium, err := exec.LookPath("chromium"); err == nil {
		status.ChromiumReady = true
		status.ChromiumPath = chromium
	} else if chromium, err := exec.LookPath("chromium-browser"); err == nil {
		status.ChromiumReady = true
		status.ChromiumPath = chromium
	} else {
		roots := []string{os.Getenv("PLAYWRIGHT_BROWSERS_PATH")}
		if home, err := os.UserHomeDir(); err == nil {
			roots = append(roots, filepath.Join(home, ".cache", "ms-playwright"))
		}
		revision := playwrightChromiumRevision(cfg.PlaywrightModule)
		for _, root := range roots {
			if strings.TrimSpace(root) == "" {
				continue
			}
			patterns := []string{filepath.Join(root, "chromium-*", "chrome-linux*", "chrome")}
			if revision != "" {
				patterns = append([]string{filepath.Join(root, "chromium-"+revision, "chrome-linux*", "chrome")}, patterns...)
			}
			for _, pattern := range patterns {
				matches, _ := filepath.Glob(pattern)
				for _, match := range matches {
					if info, err := os.Stat(match); err == nil && info.Mode().IsRegular() {
						status.ChromiumReady = true
						status.ChromiumPath = match
						break
					}
				}
				if status.ChromiumReady {
					break
				}
			}
			if status.ChromiumReady {
				break
			}
		}
	}
	if _, err := exec.LookPath("Xvfb"); err == nil {
		status.XvfbAvailable = true
	}
	status.HeadlessReady = status.Enabled && status.NodeAvailable && status.PlaywrightReady && status.ChromiumReady
	switch {
	case !status.Enabled:
		status.Detail = "the browser engine is disabled"
	case !status.NodeAvailable:
		status.Detail = "Node.js was not found"
	case !status.PlaywrightReady:
		status.Detail = "the Playwright Node module was not found"
	case !status.ChromiumReady:
		status.Detail = "Chromium was not found"
	}
	return status
}

func playwrightChromiumRevision(modulePath string) string {
	if strings.TrimSpace(modulePath) == "" {
		return ""
	}
	candidates := []string{
		filepath.Join(modulePath, "node_modules", "playwright-core", "browsers.json"),
		filepath.Join(modulePath, "browsers.json"),
	}
	for _, path := range candidates {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var manifest struct {
			Browsers []struct {
				Name     string `json:"name"`
				Revision string `json:"revision"`
			} `json:"browsers"`
		}
		if err := json.Unmarshal(data, &manifest); err != nil {
			continue
		}
		for _, browser := range manifest.Browsers {
			if browser.Name == "chromium" && browser.Revision != "" {
				return browser.Revision
			}
		}
	}
	return ""
}
