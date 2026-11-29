//go:build windows

package i2p

import "os/exec"

func setParentDeathSignal(command *exec.Cmd) {}

func terminateManagedProcess(command *exec.Cmd) {
	if command != nil && command.Process != nil {
		_ = command.Process.Kill()
	}
}
