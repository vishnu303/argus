//go:build !linux

package setup

import "os/exec"

// setPGID is a no-op on non-Linux platforms.
func setPGID(cmd *exec.Cmd) {}

// killProcessGroup terminates the command process on non-Linux platforms.
func killProcessGroup(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}
