//go:build linux

package i2p

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

func staleI2PDMatches(pid int, binary, dataDir string) (bool, error) {
	processPath := filepath.Join("/proc", strconv.Itoa(pid))
	binaryPath, err := filepath.EvalSymlinks(binary)
	if err != nil {
		return false, err
	}
	executable, err := os.Readlink(filepath.Join(processPath, "exe"))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if executable != binaryPath {
		return false, nil
	}
	commandLine, err := os.ReadFile(filepath.Join(processPath, "cmdline"))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	args := bytes.Split(commandLine, []byte{0})
	for index := 0; index+1 < len(args); index++ {
		if string(args[index]) == "--datadir" && filepath.Clean(string(args[index+1])) == filepath.Clean(dataDir) {
			return true, nil
		}
	}
	return false, nil
}

func terminateStaleI2PD(pid int, binary, dataDir string) error {
	managed, err := staleI2PDMatches(pid, binary, dataDir)
	if err != nil || !managed {
		return err
	}
	process, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return process.Signal(syscall.SIGTERM)
}

func killStaleI2PD(pid int, binary, dataDir string) error {
	managed, err := staleI2PDMatches(pid, binary, dataDir)
	if err != nil || !managed {
		return err
	}
	process, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return process.Kill()
}
