//go:build unix

package advtool

import (
	"os/exec"
	"syscall"
)

// configureProcess puts the child in its own process group so cancellation also
// stops helpers it spawned (hydra forks, wrappers spawn interpreters).
func configureProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
