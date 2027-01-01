// Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
// SPDX-License-Identifier: Apache-2.0

//go:build !windows && !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly

package main

import "errors"

func peakWorkingSetBytes() (uint64, error) {
	return 0, errors.ErrUnsupported
}
