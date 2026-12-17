//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd

package browserengine

import "os/exec"

func configureBrowserCommand(_ *exec.Cmd, _ RuntimeConfig) {}

func killBrowserProcess(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}
