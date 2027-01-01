// Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package main

import (
	"runtime"
	"syscall"
)

func peakWorkingSetBytes() (uint64, error) {
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		return 0, err
	}
	// Darwin reports bytes. Linux and the BSDs report KiB.
	peak := uint64(usage.Maxrss)
	if runtime.GOOS != "darwin" {
		peak *= 1024
	}
	return peak, nil
}
