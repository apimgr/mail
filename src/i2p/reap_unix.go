//go:build !linux && !windows

package i2p

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func staleI2PDMatches(pid int, binary, dataDir string) (bool, error) {
	output, err := exec.Command("ps", "-ww", "-p", strconv.Itoa(pid), "-o", "command=").Output()
	if err != nil {
		var exitError *exec.ExitError
		if errors.As(err, &exitError) && exitError.ExitCode() == 1 {
			return false, nil
		}
		return false, fmt.Errorf("inspect process: %w", err)
	}
	args, err := splitProcessCommand(strings.TrimSpace(string(output)))
	if err != nil || len(args) < 3 || !sameI2PPath(args[0], binary) {
		return false, nil
	}
	for index, arg := range args[:len(args)-1] {
		if arg == "--datadir" && filepath.Clean(args[index+1]) == filepath.Clean(dataDir) {
			return true, nil
		}
	}
	return false, nil
}

func splitProcessCommand(line string) ([]string, error) {
	var args []string
	var current strings.Builder
	var quote rune
	escaped := false
	for _, character := range line {
		if escaped {
			current.WriteRune(character)
			escaped = false
			continue
		}
		if character == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if character == quote {
				quote = 0
			} else {
				current.WriteRune(character)
			}
			continue
		}
		if character == '\'' || character == '"' {
			quote = character
			continue
		}
		if character == ' ' || character == '\t' {
			if current.Len() != 0 {
				args = append(args, current.String())
				current.Reset()
			}
			continue
		}
		current.WriteRune(character)
	}
	if escaped || quote != 0 {
		return nil, fmt.Errorf("unterminated process arguments")
	}
	if current.Len() != 0 {
		args = append(args, current.String())
	}
	return args, nil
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

func sameI2PPath(actual, expected string) bool {
	actualPath, actualErr := filepath.Abs(filepath.Clean(actual))
	expectedPath, expectedErr := filepath.Abs(filepath.Clean(expected))
	return actualErr == nil && expectedErr == nil && actualPath == expectedPath
}
