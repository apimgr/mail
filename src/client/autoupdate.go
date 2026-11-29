package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/apimgr/mail/src/update"
	"github.com/spf13/cobra"
)

type cliDiscovery struct {
	Data struct {
		CLIVersions map[string]struct {
			Version string `json:"version"`
			SHA256  string `json:"sha256"`
		} `json:"cli_versions"`
		CLIMinVersion string `json:"cli_min_version"`
	} `json:"data"`
}

func addCLIUpdateCommand(root *cobra.Command, state *cliState) {
	command := &cobra.Command{
		Use:       "update <check|yes>",
		Short:     "Check for or install a server-provided CLI update",
		Args:      cobra.ExactArgs(1),
		ValidArgs: []string{"check", "yes"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if args[0] != "check" && args[0] != "yes" {
				return fmt.Errorf("unknown update command %q", args[0])
			}
			discovery, err := fetchCLIDiscovery(cmd.Context(), state)
			if err != nil {
				return fmt.Errorf("CLI update check failed: %w", err)
			}
			return applyCLIUpdate(cmd.Context(), state, discovery, args[0] == "yes", true, args[0] == "check")
		},
	}
	root.AddCommand(command)
}

func fetchCLIDiscovery(ctx context.Context, state *cliState) (cliDiscovery, error) {
	var discovery cliDiscovery
	base, err := url.Parse(strings.TrimRight(strings.TrimSpace(state.server), "/"))
	if err != nil || base.Host == "" || base.User != nil || (base.Scheme != "http" && base.Scheme != "https") {
		return discovery, errors.New("server URL is invalid")
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/api/autodiscover"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base.String(), nil)
	if err != nil {
		return discovery, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", ProjectName+"-cli/"+Version)
	if state.token != "" {
		request.Header.Set("Authorization", "Bearer "+state.token)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		return discovery, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return discovery, fmt.Errorf("server returned %s", response.Status)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return discovery, err
	}
	var decoded struct {
		OK   bool `json:"ok"`
		Data struct {
			CLIVersions map[string]struct {
				Version string `json:"version"`
				SHA256  string `json:"sha256"`
			} `json:"cli_versions"`
			CLIMinVersion string `json:"cli_min_version"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return discovery, fmt.Errorf("decode autodiscover response: %w", err)
	}
	if !decoded.OK {
		return discovery, errors.New("server returned an invalid autodiscover response")
	}
	discovery.Data.CLIVersions = decoded.Data.CLIVersions
	discovery.Data.CLIMinVersion = decoded.Data.CLIMinVersion
	return discovery, nil
}

func checkCLIUpdate(ctx context.Context, state *cliState) error {
	if state.server == "" {
		return nil
	}
	discovery, err := fetchCLIDiscovery(ctx, state)
	if err != nil {
		return nil
	}
	return applyCLIUpdate(ctx, state, discovery, false, false, false)
}

func applyCLIUpdate(ctx context.Context, state *cliState, discovery cliDiscovery, force, report, checkOnly bool) error {
	if minimum := strings.TrimSpace(discovery.Data.CLIMinVersion); minimum != "" && update.CompareVersions(Version, minimum) < 0 && !force {
		auditCLIAutoUpdate(state, "cli.update_forced", map[string]string{"current_version": Version, "minimum": minimum})
		return fmt.Errorf("this CLI is too old; the server requires %s — run 'mail-cli --update yes' to upgrade", minimum)
	}
	platform := runtime.GOOS + "-" + runtime.GOARCH
	release, ok := discovery.Data.CLIVersions[platform]
	if !ok || strings.TrimSpace(release.Version) == "" {
		if minimum := strings.TrimSpace(discovery.Data.CLIMinVersion); force && minimum != "" && update.CompareVersions(Version, minimum) < 0 {
			return fmt.Errorf("this CLI is too old; the server requires %s, but no compatible CLI binary is available", minimum)
		}
		if report {
			_, _ = fmt.Fprintln(state.stdout, "No CLI update is available")
		}
		return nil
	}
	if minimum := strings.TrimSpace(discovery.Data.CLIMinVersion); force && minimum != "" && update.CompareVersions(release.Version, minimum) < 0 {
		return fmt.Errorf("server requires CLI %s, but the newest available binary is %s", minimum, release.Version)
	}
	comparison := update.CompareVersions(Version, release.Version)
	if comparison >= 0 {
		if minimum := strings.TrimSpace(discovery.Data.CLIMinVersion); minimum != "" && update.CompareVersions(Version, minimum) < 0 {
			return fmt.Errorf("server requires CLI %s, but the published binary is only %s", minimum, release.Version)
		}
		if report {
			_, _ = fmt.Fprintf(state.stdout, "mail-cli is up to date (%s)\n", Version)
		}
		return nil
	}
	if checkOnly {
		_, _ = fmt.Fprintf(state.stdout, "Update available: %s (current %s)\n", release.Version, Version)
		return nil
	}
	if !force {
		if isTerminal(os.Stdin) {
			if _, err := fmt.Fprintf(state.stderr, "CLI update %s is available (current %s). Install it now? [y/N] ", release.Version, Version); err != nil {
				return err
			}
			answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
			if err != nil && err != io.EOF {
				return err
			}
			if !strings.EqualFold(strings.TrimSpace(answer), "yes") && !strings.EqualFold(strings.TrimSpace(answer), "y") {
				return nil
			}
		} else if !state.config.Update.Auto {
			return nil
		}
	}
	downloadURL := strings.TrimRight(state.server, "/") + "/cli/binaries/mail-cli-" + platform
	if runtime.GOOS == "windows" {
		downloadURL += ".exe"
	}
	updateEvent := strings.Join([]string{Version, release.Version, platform}, "|")
	if err := os.Setenv("MAIL_CLI_UPDATE_COMPLETED", updateEvent); err != nil {
		return fmt.Errorf("prepare CLI update audit: %w", err)
	}
	if err := update.InstallCLI(ctx, downloadURL, release.SHA256); err != nil {
		_ = os.Unsetenv("MAIL_CLI_UPDATE_COMPLETED")
		if strings.Contains(err.Error(), "checksum mismatch") {
			auditCLIAutoUpdate(state, "cli.update_checksum_invalid", map[string]string{"old_version": Version, "new_version": release.Version, "os_arch": platform})
		}
		if strings.Contains(err.Error(), "permission to update") {
			return err
		}
		return fmt.Errorf("CLI update failed: %w", err)
	}
	return nil
}

func recordCompletedCLIUpdate(state *cliState) {
	value := strings.TrimSpace(os.Getenv("MAIL_CLI_UPDATE_COMPLETED"))
	if value == "" {
		return
	}
	_ = os.Unsetenv("MAIL_CLI_UPDATE_COMPLETED")
	parts := strings.Split(value, "|")
	if len(parts) != 3 {
		return
	}
	auditCLIAutoUpdate(state, "cli.update_completed", map[string]string{"old_version": parts[0], "new_version": parts[1], "os_arch": parts[2]})
}

func auditCLIAutoUpdate(state *cliState, event string, fields map[string]string) {
	entry := map[string]any{"timestamp": time.Now().UTC().Format(time.RFC3339Nano), "event": event}
	for key, value := range fields {
		entry[key] = value
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	if state.stderr != nil {
		_, _ = fmt.Fprintln(state.stderr, string(data))
	}
	if state.configFile == "" {
		return
	}
	directory := filepath.Dir(state.configFile)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(directory, 0o700); err != nil {
			return
		}
	}
	path := filepath.Join(directory, "cli.log")
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	if runtime.GOOS != "windows" {
		_ = file.Chmod(0o600)
	}
	_, _ = file.Write(append(data, '\n'))
	_ = file.Close()
}
