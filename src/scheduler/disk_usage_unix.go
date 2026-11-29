//go:build !windows

package scheduler

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"

	"golang.org/x/sys/unix"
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
	var stat unix.Statfs_t
	if err := unix.Statfs(path, &stat); err != nil {
		return DiskUsage{}, err
	}
	blockSize, validBlockSize := filesystemUint(stat.Bsize)
	if !validBlockSize || blockSize == 0 || stat.Blocks == 0 || stat.Bfree > stat.Blocks {
		return DiskUsage{}, fmt.Errorf("filesystem returned invalid capacity data")
	}
	if stat.Blocks > ^uint64(0)/blockSize {
		return DiskUsage{}, fmt.Errorf("filesystem capacity overflows")
	}
	total := stat.Blocks * blockSize
	used := (stat.Blocks - stat.Bfree) * blockSize
	freeBlocks, validFreeBlocks := filesystemUint(stat.Bavail)
	if !validFreeBlocks {
		return DiskUsage{}, fmt.Errorf("filesystem returned invalid available capacity")
	}
	if freeBlocks > stat.Blocks {
		freeBlocks = stat.Blocks
	}
	free := freeBlocks * blockSize
	volumeID := filesystemID(info, path)
	return DiskUsage{Path: path, VolumeID: volumeID, UsedPercent: float64(used) * 100 / float64(total), FreeBytes: free}, nil
}

func filesystemUint(value any) (uint64, bool) {
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		integer := reflected.Int()
		if integer < 0 {
			return 0, false
		}
		return uint64(integer), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return reflected.Uint(), true
	default:
		return 0, false
	}
}

func filesystemID(info os.FileInfo, path string) string {
	sys := reflect.ValueOf(info.Sys())
	if sys.IsValid() && sys.Kind() == reflect.Pointer && !sys.IsNil() {
		field := sys.Elem().FieldByName("Dev")
		if field.IsValid() {
			return fmt.Sprintf("device:%v", field.Interface())
		}
	}
	return "path:" + filepath.Clean(path)
}
