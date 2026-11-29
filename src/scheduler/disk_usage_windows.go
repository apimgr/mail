//go:build windows

package scheduler

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func cleanDiskPath(path string) string {
	return filepath.Clean(path)
}

func diskUsage(path string) (DiskUsage, error) {
	info, err := os.Stat(path)
	if err != nil {
		return DiskUsage{}, err
	}
	if !info.IsDir() {
		return DiskUsage{}, fmt.Errorf("path is not a directory")
	}
	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return DiskUsage{}, err
	}
	pathPtr, err := windows.UTF16PtrFromString(absolutePath)
	if err != nil {
		return DiskUsage{}, err
	}
	volumePath := make([]uint16, 32768)
	if err := windows.GetVolumePathName(pathPtr, &volumePath[0], uint32(len(volumePath))); err != nil {
		return DiskUsage{}, err
	}
	var volumeName [128]uint16
	if err := windows.GetVolumeNameForVolumeMountPoint(&volumePath[0], &volumeName[0], uint32(len(volumeName))); err != nil {
		return DiskUsage{}, err
	}
	var available, total, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(pathPtr, &available, &total, &totalFree); err != nil {
		return DiskUsage{}, err
	}
	if total == 0 || available > total {
		return DiskUsage{}, fmt.Errorf("filesystem returned invalid capacity data")
	}
	used := total - available
	return DiskUsage{Path: path, VolumeID: "volume:" + windows.UTF16ToString(volumeName[:]), UsedPercent: float64(used) * 100 / float64(total), FreeBytes: available}, nil
}
