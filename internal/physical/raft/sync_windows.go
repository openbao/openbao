// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

//go:build windows

package raft

// syncDir is a no-op on Windows, which does not support directory fsync.
func syncDir(string) error {
	return nil
}
