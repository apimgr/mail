package server

import "testing"

func TestI2PHealthLifecycleMapping(t *testing.T) {
	for _, test := range []struct{ lifecycle, status string }{
		{"disabled", "disabled"},
		{"no_provider", "disabled"},
		{"starting", "starting"},
		{"building", "starting"},
		{"running", "healthy"},
		{"error", "unavailable"},
	} {
		if got := i2pHealthStatus(test.lifecycle); got != test.status {
			t.Errorf("i2pHealthStatus(%q) = %q, want %q", test.lifecycle, got, test.status)
		}
	}
}

func TestTorHealthLifecycleMapping(t *testing.T) {
	for _, test := range []struct{ lifecycle, status string }{
		{"disabled", "disabled"},
		{"starting", "starting"},
		{"healthy", "healthy"},
		{"unavailable", "unavailable"},
	} {
		if got := torHealthStatus(test.lifecycle); got != test.status {
			t.Errorf("torHealthStatus(%q) = %q, want %q", test.lifecycle, got, test.status)
		}
	}
}
