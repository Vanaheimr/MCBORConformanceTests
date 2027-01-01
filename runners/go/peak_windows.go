// Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"syscall"
	"unsafe"
)

func peakWorkingSetBytes() (uint64, error) {
	process, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0, err
	}
	// PROCESS_MEMORY_COUNTERS uses DWORD for the first two fields and SIZE_T
	// for all eight memory counters, including the peak working set in bytes.
	var counters struct {
		size, pageFaults uint32
		peakWorkingSet   uintptr
		remaining        [7]uintptr
	}
	counters.size = uint32(unsafe.Sizeof(counters))
	info := syscall.NewLazyDLL("kernel32.dll").NewProc("K32GetProcessMemoryInfo")
	ok, _, err := info.Call(uintptr(process), uintptr(unsafe.Pointer(&counters)), uintptr(counters.size))
	if ok == 0 {
		return 0, err
	}
	return uint64(counters.peakWorkingSet), nil
}
