package mailservice

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestManagerCommandUsesAllowlistedArguments(t *testing.T) {
	for _, test := range []struct {
		manager string
		want    string
	}{
		{manager: "systemd", want: "systemctl"},
		{manager: "openrc", want: "rc-service"},
		{manager: "sysv", want: "service"},
		{manager: "freebsd", want: "service"},
	} {
		command, args, err := managerCommand(serviceManager{name: test.manager}, "postfix", "restart")
		if err != nil || command != test.want || !reflect.DeepEqual(args, []string{"postfix", "restart"}) && test.manager != "systemd" {
			t.Errorf("managerCommand(%q) = %q %v, err=%v", test.manager, command, args, err)
		}
		if test.manager == "systemd" && !reflect.DeepEqual(args, []string{"restart", "postfix"}) {
			t.Errorf("systemd args = %v", args)
		}
	}
	if _, _, err := managerCommand(serviceManager{name: "unsupported"}, "postfix", "start"); err != ErrManagerMissing {
		t.Fatalf("unsupported manager error = %v", err)
	}
}

func TestInspectComponentWithoutManagerOrInstallation(t *testing.T) {
	notInstalled := inspectComponent(serviceManager{name: "systemd"}, Component{Name: "postfix"})
	if notInstalled.Status != "not_installed" || notInstalled.Running != nil {
		t.Fatalf("missing component inspection = %+v", notInstalled)
	}
	installed := inspectComponent(serviceManager{}, Component{Name: "policyd", Installed: true})
	if installed.Status != "unknown" || installed.Running != nil {
		t.Fatalf("installed component without manager = %+v", installed)
	}
}

func TestParseSystemdTimestampAndElapsedSince(t *testing.T) {
	for _, value := range []string{"Mon 2026-11-23 10:30:00 UTC", "Mon 2026-11-23 10:30:00 +0000"} {
		if parsed := parseSystemdTimestamp(value); parsed.IsZero() {
			t.Errorf("parseSystemdTimestamp(%q) returned zero", value)
		}
	}
	if parsed := parseSystemdTimestamp("not a timestamp"); !parsed.IsZero() {
		t.Fatalf("invalid timestamp parsed as %s", parsed)
	}
	if got := elapsedSince(time.Time{}); got != "" {
		t.Fatalf("elapsedSince(zero) = %q", got)
	}
	if got := elapsedSince(time.Now().Add(time.Minute)); got != "" {
		t.Fatalf("elapsedSince(future) = %q", got)
	}
	if got := elapsedSince(time.Now().Add(-time.Hour)); got == "" {
		t.Fatal("elapsedSince(past) returned empty string")
	}
}

func TestServiceUnitAndPIDParsing(t *testing.T) {
	if got := serviceUnit("amavis"); got != "amavisd" {
		t.Fatalf("amavis service unit = %q", got)
	}
	for input, want := range map[string]int{"postfix is running as pid 1234": 1234, "stopped": 0, "pid not-a-number": 0} {
		if got := parsePID(input); got != want {
			t.Errorf("parsePID(%q) = %d, want %d", input, got, want)
		}
	}
}

func TestProcessUptimeUsesExactPIDAndRejectsInvalidResults(t *testing.T) {
	called := false
	got := processUptime(context.Background(), 1234, func(_ context.Context, command string, args ...string) (string, error) {
		called = true
		if command != "ps" || !reflect.DeepEqual(args, []string{"-o", "etime=", "-p", "1234"}) {
			t.Fatalf("process uptime probe = %q %v", command, args)
		}
		return "  1-02:03:04\n", nil
	})
	if !called || got != "1-02:03:04" {
		t.Fatalf("processUptime() = %q, called=%v", got, called)
	}
	if got := processUptime(context.Background(), 0, func(context.Context, string, ...string) (string, error) {
		t.Fatal("zero PID triggered a process probe")
		return "", nil
	}); got != "" {
		t.Fatalf("zero-PID uptime = %q", got)
	}
	if got := processUptime(context.Background(), 1234, func(context.Context, string, ...string) (string, error) {
		return strings.Repeat("x", 33), nil
	}); got != "" {
		t.Fatalf("oversized uptime = %q", got)
	}
	if got := processUptime(context.Background(), 1234, func(context.Context, string, ...string) (string, error) {
		return "not-an-uptime", nil
	}); got != "" {
		t.Fatalf("invalid uptime = %q", got)
	}
}

func TestComponentVersionUsesServiceSpecificBoundedProbes(t *testing.T) {
	tests := []struct {
		component string
		command   string
		args      []string
	}{
		{component: "postfix", command: "postconf", args: []string{"-h", "mail_version"}},
		{component: "dovecot", command: "dovecot", args: []string{"--version"}},
		{component: "spamassassin", command: "spamassassin", args: []string{"--version"}},
		{component: "pyzor", command: "pyzor", args: []string{"--version"}},
		{component: "razor", command: "razor-admin", args: []string{"-v"}},
		{component: "rspamd", command: "rspamd", args: []string{"--version"}},
		{component: "clamav", command: "clamscan", args: []string{"--version"}},
		{component: "opendkim", command: "opendkim", args: []string{"-V"}},
		{component: "fail2ban", command: "fail2ban-client", args: []string{"-V"}},
		{component: "postgrey", command: "postgrey", args: []string{"--version"}},
	}
	for _, test := range tests {
		t.Run(test.component, func(t *testing.T) {
			called := false
			got := componentVersionWithRunner(test.component, func(_ context.Context, command string, args ...string) (string, error) {
				called = true
				if command != test.command || !reflect.DeepEqual(args, test.args) {
					t.Errorf("probe = %q %v, want %q %v", command, args, test.command, test.args)
				}
				return strings.Repeat("v", 140) + "\nignored output", nil
			})
			if !called {
				t.Fatal("version probe was not called")
			}
			if len(got) != 128 || strings.Contains(got, "ignored") {
				t.Fatalf("version result = %q, want the first line capped at 128 bytes", got)
			}
		})
	}
}

func TestComponentVersionDoesNotProbeComponentsWithoutVersionCommands(t *testing.T) {
	called := false
	if got := componentVersionWithRunner("policyd", func(context.Context, string, ...string) (string, error) {
		called = true
		return "unexpected", nil
	}); got != "" {
		t.Fatalf("policyd version = %q, want empty", got)
	}
	if called {
		t.Fatal("component without a version probe executed a command")
	}
}
