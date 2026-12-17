//go:build linux || darwin || freebsd || netbsd || openbsd

package browserengine

import (
	"os"
	"os/exec"
	"syscall"
)

func configureBrowserCommand(cmd *exec.Cmd, cfg RuntimeConfig) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if os.Geteuid() == 0 && cfg.DropPrivileges {
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(cfg.ExecUID), Gid: uint32(cfg.ExecGID)}
	}
}

func killBrowserProcess(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}
