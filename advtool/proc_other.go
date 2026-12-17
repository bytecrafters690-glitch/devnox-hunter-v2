//go:build !unix

package advtool

import "os/exec"

func configureProcess(cmd *exec.Cmd) {}
