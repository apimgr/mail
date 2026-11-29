package i2p

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

func reapStaleI2PD(pidPath, binary, dataDir string) error {
	data, err := os.ReadFile(pidPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read PID file: %w", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid < 2 {
		return removeStalePIDFile(pidPath)
	}
	managed, err := staleI2PDMatches(pid, binary, dataDir)
	if err != nil {
		return fmt.Errorf("verify PID %d: %w", pid, err)
	}
	if !managed {
		return removeStalePIDFile(pidPath)
	}
	if err := terminateStaleI2PD(pid, binary, dataDir); err != nil {
		return fmt.Errorf("terminate PID %d: %w", pid, err)
	}
	stopped, err := waitForStaleI2PDExit(pid, binary, dataDir, 10*time.Second)
	if err != nil {
		return err
	}
	if !stopped {
		if err := killStaleI2PD(pid, binary, dataDir); err != nil {
			return fmt.Errorf("kill PID %d: %w", pid, err)
		}
		stopped, err = waitForStaleI2PDExit(pid, binary, dataDir, 5*time.Second)
		if err != nil {
			return err
		}
	}
	if !stopped {
		return fmt.Errorf("PID %d is still running after termination", pid)
	}
	return removeStalePIDFile(pidPath)
}

func waitForStaleI2PDExit(pid int, binary, dataDir string, timeout time.Duration) (bool, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		managed, err := staleI2PDMatches(pid, binary, dataDir)
		if err != nil {
			return false, fmt.Errorf("verify PID %d while waiting for exit: %w", pid, err)
		}
		if !managed {
			return true, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	managed, err := staleI2PDMatches(pid, binary, dataDir)
	if err != nil {
		return false, fmt.Errorf("verify PID %d after timeout: %w", pid, err)
	}
	return !managed, nil
}

func removeStalePIDFile(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove stale PID file: %w", err)
	}
	return nil
}
