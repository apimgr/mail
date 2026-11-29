package scheduler

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/apimgr/mail/src/logger"
)

// DiskUsage reports the usage of one filesystem volume.
type DiskUsage struct {
	Path        string
	VolumeID    string
	UsedPercent float64
	FreeBytes   uint64
}

// DiskLowAlert contains the operator-facing values for one low-space alert.
type DiskLowAlert struct {
	Path             string
	UsedPercent      float64
	FreeBytes        uint64
	ThresholdPercent float64
}

// DiskLowNotifier sends an operator email for a disk-space alert.
type DiskLowNotifier func(context.Context, DiskLowAlert) error

type diskCheckOptions struct {
	paths     []string
	threshold float64
	repeat    time.Duration
	notify    DiskLowNotifier
	probe     func(string) (DiskUsage, error)
	disabled  bool
}

type diskAlert struct {
	lastSent time.Time
}

// SetDiskCheck configures paths and notifications before the scheduler starts.
func (s *Scheduler) SetDiskCheck(paths []string, thresholdPercent float64, repeat time.Duration, notify DiskLowNotifier) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return fmt.Errorf("disk check cannot be configured after scheduler startup")
	}
	if len(paths) != 3 {
		return fmt.Errorf("disk check requires data, log, and backup paths")
	}
	if thresholdPercent <= 0 || thresholdPercent > 100 {
		return fmt.Errorf("disk check threshold must be between 0 and 100")
	}
	if repeat <= 0 {
		return fmt.Errorf("disk check repeat interval must be positive")
	}
	cleaned := make([]string, 0, len(paths))
	for _, path := range paths {
		path = strings.TrimSpace(path)
		if path == "" {
			return fmt.Errorf("disk check paths must not be empty")
		}
		path = cleanDiskPath(path)
		cleaned = append(cleaned, path)
	}
	s.diskCheck = diskCheckOptions{paths: cleaned, threshold: thresholdPercent, repeat: repeat, notify: notify, probe: diskUsage}
	return nil
}

// DisableDiskCheck disables probing when server.notifications.disk_low.enabled is false.
func (s *Scheduler) DisableDiskCheck() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return fmt.Errorf("disk check cannot be configured after scheduler startup")
	}
	s.diskCheck = diskCheckOptions{disabled: true}
	return nil
}

func (s *Scheduler) taskDiskCheck(ctx context.Context) error {
	s.mu.RLock()
	options := diskCheckOptions{
		paths:     append([]string(nil), s.diskCheck.paths...),
		threshold: s.diskCheck.threshold,
		repeat:    s.diskCheck.repeat,
		notify:    s.diskCheck.notify,
		probe:     s.diskCheck.probe,
		disabled:  s.diskCheck.disabled,
	}
	s.mu.RUnlock()
	if options.disabled {
		return nil
	}
	if len(options.paths) != 3 || options.threshold <= 0 || options.repeat <= 0 || options.probe == nil {
		s.mu.Lock()
		if !s.diskCheckMissingWarned {
			logger.Warn("Disk check is not configured; skipping disk-space monitoring")
			s.diskCheckMissingWarned = true
		}
		s.mu.Unlock()
		return nil
	}

	volumes := make(map[string]DiskUsage, len(options.paths))
	for _, path := range options.paths {
		usage, err := options.probe(path)
		if err != nil {
			return fmt.Errorf("inspect disk usage for %s: %w", path, err)
		}
		if usage.VolumeID == "" {
			return fmt.Errorf("inspect disk usage for %s: filesystem identity is empty", path)
		}
		if _, exists := volumes[usage.VolumeID]; !exists {
			volumes[usage.VolumeID] = usage
		}
	}

	return s.processDiskUsages(ctx, options, volumes, time.Now().UTC())
}

func (s *Scheduler) processDiskUsages(ctx context.Context, options diskCheckOptions, volumes map[string]DiskUsage, now time.Time) error {
	var notificationErr error
	for volumeID, usage := range volumes {
		if usage.UsedPercent >= options.threshold {
			s.diskMu.Lock()
			alert, active := s.diskAlertState[volumeID]
			shouldNotify := !active || now.Sub(alert.lastSent) >= options.repeat
			if shouldNotify {
				s.diskAlertState[volumeID] = diskAlert{lastSent: now}
			}
			s.diskMu.Unlock()
			if !shouldNotify {
				continue
			}
			logger.Warnf("Disk space low: path=%s used_percent=%.1f free_bytes=%d threshold_percent=%.1f", usage.Path, usage.UsedPercent, usage.FreeBytes, options.threshold)
			if options.notify != nil {
				if err := options.notify(ctx, DiskLowAlert{Path: usage.Path, UsedPercent: usage.UsedPercent, FreeBytes: usage.FreeBytes, ThresholdPercent: options.threshold}); err != nil {
					logger.Warnf("Disk space notification could not be sent for %s", usage.Path)
					notificationErr = errorsJoin(notificationErr, fmt.Errorf("send disk-space notification for %s: %w", usage.Path, err))
				}
			}
			continue
		}
		if usage.UsedPercent <= options.threshold-5 {
			s.diskMu.Lock()
			_, active := s.diskAlertState[volumeID]
			delete(s.diskAlertState, volumeID)
			s.diskMu.Unlock()
			if active {
				logger.Infof("Disk space recovered: path=%s used_percent=%.1f threshold_percent=%.1f", usage.Path, usage.UsedPercent, options.threshold)
			}
		}
	}
	return notificationErr
}

func errorsJoin(current, next error) error {
	if current == nil {
		return next
	}
	return fmt.Errorf("%v; %w", current, next)
}
