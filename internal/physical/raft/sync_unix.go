// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

//go:build !windows

package raft

import "os"

// syncDir fsyncs the directory at path so newly created names inside it
// survive a power cut. Windows has no directory fsync; see sync_windows.go.
func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	err = f.Sync()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
