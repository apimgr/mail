package scheduler

import (
	"context"
	"testing"
	"time"
)

func TestDiskCheckDeduplicatesRepeatsAndResetsAfterRecovery(t *testing.T) {
	s := &Scheduler{diskAlertState: make(map[string]diskAlert)}
	var alerts []DiskLowAlert
	options := diskCheckOptions{
		threshold: 85,
		repeat:    24 * time.Hour,
		notify: func(_ context.Context, alert DiskLowAlert) error {
			alerts = append(alerts, alert)
			return nil
		},
	}
	base := time.Date(2026, time.November, 28, 12, 0, 0, 0, time.UTC)
	volumes := map[string]DiskUsage{
		"device:1": {Path: "/data", VolumeID: "device:1", UsedPercent: 91, FreeBytes: 10},
	}
	if err := s.processDiskUsages(context.Background(), options, volumes, base); err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].Path != "/data" || alerts[0].ThresholdPercent != 85 {
		t.Fatalf("first alert = %#v", alerts)
	}
	if err := s.processDiskUsages(context.Background(), options, volumes, base.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 {
		t.Fatalf("repeat sent before interval: got %d alerts", len(alerts))
	}
	if err := s.processDiskUsages(context.Background(), options, volumes, base.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 2 {
		t.Fatalf("repeat count after interval = %d, want 2", len(alerts))
	}
	volumes["device:1"] = DiskUsage{Path: "/data", VolumeID: "device:1", UsedPercent: 80}
	if err := s.processDiskUsages(context.Background(), options, volumes, base.Add(25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, exists := s.diskAlertState["device:1"]; exists {
		t.Fatal("recovered volume remained in alert state")
	}
	volumes["device:1"] = DiskUsage{Path: "/data", VolumeID: "device:1", UsedPercent: 90}
	if err := s.processDiskUsages(context.Background(), options, volumes, base.Add(26*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 3 {
		t.Fatalf("alert count after recovery = %d, want 3", len(alerts))
	}
}

func TestDiskCheckProbesEveryConfiguredPathAndDeduplicatesVolumes(t *testing.T) {
	s := &Scheduler{diskAlertState: make(map[string]diskAlert)}
	probed := make(map[string]int)
	alerts := 0
	s.diskCheck = diskCheckOptions{
		paths:     []string{"/data", "/logs", "/backups"},
		threshold: 85,
		repeat:    24 * time.Hour,
		probe: func(path string) (DiskUsage, error) {
			probed[path]++
			return DiskUsage{Path: path, VolumeID: "device:shared", UsedPercent: 90, FreeBytes: 20}, nil
		},
		notify: func(context.Context, DiskLowAlert) error {
			alerts++
			return nil
		},
	}
	if err := s.taskDiskCheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/data", "/logs", "/backups"} {
		if probed[path] != 1 {
			t.Errorf("probe count for %s = %d, want 1", path, probed[path])
		}
	}
	if alerts != 1 {
		t.Fatalf("alerts for one shared volume = %d, want 1", alerts)
	}
}

func TestSetDiskCheckRejectsInvalidConfiguration(t *testing.T) {
	s := &Scheduler{}
	cases := []struct {
		name      string
		paths     []string
		threshold float64
		repeat    time.Duration
	}{
		{name: "empty paths", paths: nil, threshold: 85, repeat: time.Hour},
		{name: "empty path", paths: []string{"/data", "  ", "/backups"}, threshold: 85, repeat: time.Hour},
		{name: "missing configured volume", paths: []string{"/data", "/logs"}, threshold: 85, repeat: time.Hour},
		{name: "zero threshold", paths: []string{"/data", "/logs", "/backups"}, threshold: 0, repeat: time.Hour},
		{name: "over threshold", paths: []string{"/data", "/logs", "/backups"}, threshold: 101, repeat: time.Hour},
		{name: "zero repeat", paths: []string{"/data", "/logs", "/backups"}, threshold: 85, repeat: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := s.SetDiskCheck(tc.paths, tc.threshold, tc.repeat, nil); err == nil {
				t.Fatal("invalid disk check configuration was accepted")
			}
		})
	}
}

func TestDisabledDiskCheckSkipsWithoutProbing(t *testing.T) {
	s := &Scheduler{}
	if err := s.DisableDiskCheck(); err != nil {
		t.Fatal(err)
	}
	if err := s.taskDiskCheck(context.Background()); err != nil {
		t.Fatalf("disabled disk check returned an error: %v", err)
	}
}
