//go:build windows

package i2p

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

func staleI2PDMatches(pid int, executable, dataDir string) (bool, error) {
	output, err := runI2PProcessCommand(pid, executable, dataDir, false)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(output) == "MATCH", nil
}

func terminateStaleI2PD(pid int, executable, dataDir string) error {
	output, err := runI2PProcessCommand(pid, executable, dataDir, true)
	if err != nil {
		return err
	}
	if strings.TrimSpace(output) != "TERMINATED" {
		return fmt.Errorf("process identity changed before termination")
	}
	return nil
}

func killStaleI2PD(pid int, executable, dataDir string) error {
	return terminateStaleI2PD(pid, executable, dataDir)
}

func runI2PProcessCommand(pid int, executable, dataDir string, terminate bool) (string, error) {
	fullExecutable, err := filepath.Abs(executable)
	if err != nil {
		return "", err
	}
	fullDataDir, err := filepath.Abs(dataDir)
	if err != nil {
		return "", err
	}
	processAction := "Write-Output 'MATCH'"
	if terminate {
		processAction = "$null = $p.Terminate(); Write-Output 'TERMINATED'"
	}
	command := fmt.Sprintf("$p = Get-CimInstance Win32_Process -Filter 'ProcessId = %d'; if (-not $p) { Write-Output 'MISSING'; exit 0 }; $exe = [IO.Path]::GetFullPath('%s'); $data = [IO.Path]::GetFullPath('%s'); $pattern = '--datadir(?:\\s+|=)\"?' + [regex]::Escape($data) + '\"?(?:\\s|$)'; if ([string]::Equals([IO.Path]::GetFullPath($p.ExecutablePath), $exe, [StringComparison]::OrdinalIgnoreCase) -and $p.CommandLine -match $pattern) { %s } else { Write-Output 'MISMATCH' }", pid, powershellLiteral(fullExecutable), powershellLiteral(fullDataDir), processAction)
	encodedRunes := utf16.Encode([]rune(command))
	encodedBytes := make([]byte, len(encodedRunes)*2)
	for index, value := range encodedRunes {
		binary.LittleEndian.PutUint16(encodedBytes[index*2:], value)
	}
	encoded := base64.StdEncoding.EncodeToString(encodedBytes)
	output, err := exec.Command("powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded).Output()
	if err != nil {
		return "", fmt.Errorf("inspect or terminate process %d: %w", pid, err)
	}
	return strings.TrimSpace(string(output)), nil
}

func powershellLiteral(value string) string {
	return strings.ReplaceAll(value, "'", "''")
}
