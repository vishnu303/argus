//go:build linux

package setup

import (
	"os/exec"
	"syscall"
)

// setPGID sets the Setpgid field on SysProcAttr to isolate process groups on Linux.
func setPGID(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

// killProcessGroup terminates the entire process group created via setPGID,
// falling back to killing the parent process if group signaling fails.
func killProcessGroup(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		return cmd.Process.Kill()
	}
	return nil
}
