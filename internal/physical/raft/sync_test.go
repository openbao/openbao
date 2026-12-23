// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package raft

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/hashicorp/go-hclog"
)

func TestSyncDir(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := syncDir(dir); err != nil {
		t.Fatalf("syncDir(%s) = %v", dir, err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	missing := filepath.Join(dir, "missing")
	if err := syncDir(missing); err == nil {
		t.Fatal("syncDir(missing) succeeded")
	}
}

func TestWriteNodeID(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	nodeIDPath := filepath.Join(dir, "node-id")

	checkNodeID := func(want string) {
		t.Helper()
		got, err := os.ReadFile(nodeIDPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Fatalf("node-id = %q, want %q", got, want)
		}
		if runtime.GOOS != "windows" {
			st, err := os.Stat(nodeIDPath)
			if err != nil {
				t.Fatal(err)
			}
			if gotMode := st.Mode().Perm(); gotMode != 0o600 {
				t.Fatalf("node-id mode = %#o, want %#o", gotMode, 0o600)
			}
		}
	}

	if err := writeNodeID(dir, "node-123"); err != nil {
		t.Fatal(err)
	}
	checkNodeID("node-123")

	// Overwriting an existing node-id must atomically replace content and keep 0600 mode.
	if err := writeNodeID(dir, "node-456"); err != nil {
		t.Fatal(err)
	}
	checkNodeID("node-456")
}

func TestEnsurePathSyncsNestedParents(t *testing.T) {
	t.Parallel()

	var synced []string
	recordSync := func(path string) error {
		synced = append(synced, path)
		return syncDir(path)
	}

	base := t.TempDir()
	nested := filepath.Join(base, "a", "b", "c")
	if err := ensurePath(nested, true, recordSync); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{
		base,
		filepath.Join(base, "a"),
		filepath.Join(base, "a", "b"),
		nested,
	} {
		st, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat %s: %v", dir, err)
		}
		if !st.IsDir() {
			t.Fatalf("%s is not a directory", dir)
		}
	}
	want := []string{base, filepath.Join(base, "a"), filepath.Join(base, "a", "b")}
	if !slices.Equal(synced, want) {
		t.Fatalf("synced = %q, want %q", synced, want)
	}

	// Re-running on an already-existing directory must not sync its parent.
	synced = nil
	if err := ensurePath(nested, true, recordSync); err != nil {
		t.Fatal(err)
	}
	if len(synced) != 0 {
		t.Fatalf("synced existing dir = %q, want none", synced)
	}

	// Trailing slash on a newly created path must sync each newly created parent,
	// not the leaf directory itself.
	synced = nil
	trailingBase := t.TempDir()
	trailingNew := filepath.Join(trailingBase, "t1", "t2") + string(filepath.Separator)
	if err := ensurePath(trailingNew, true, recordSync); err != nil {
		t.Fatal(err)
	}
	want = []string{trailingBase, filepath.Join(trailingBase, "t1")}
	if !slices.Equal(synced, want) {
		t.Fatalf("synced trailing new = %q, want %q", synced, want)
	}

	// Trailing slash on an already-existing directory must not sync anything.
	synced = nil
	if err := ensurePath(trailingNew, true, recordSync); err != nil {
		t.Fatal(err)
	}
	if len(synced) != 0 {
		t.Fatalf("synced trailing existing = %q, want none", synced)
	}

	// dir=false creates and syncs parent directories without creating the file.
	synced = nil
	base2 := t.TempDir()
	filePath := filepath.Join(base2, "x", "y", "file.db")
	if err := ensurePath(filePath, false, recordSync); err != nil {
		t.Fatal(err)
	}
	want = []string{base2, filepath.Join(base2, "x")}
	if !slices.Equal(synced, want) {
		t.Fatalf("synced = %q, want %q", synced, want)
	}
	parent := filepath.Join(base2, "x", "y")
	st, err := os.Stat(parent)
	if err != nil {
		t.Fatalf("stat %s: %v", parent, err)
	}
	if !st.IsDir() {
		t.Fatalf("%s is not a directory", parent)
	}
	if _, err := os.Lstat(filePath); !os.IsNotExist(err) {
		t.Fatalf("file.db exists or stat failed: %v", err)
	}
}

func TestNewRaftBackendExistingPathUnderExecuteOnlyParent(t *testing.T) {
	t.Parallel()

	if runtime.GOOS == "windows" {
		t.Skip("POSIX directory permissions do not apply on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses execute-only directory permission checks")
	}

	parent := filepath.Join(t.TempDir(), "parent")
	dataDir := filepath.Join(parent, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Mode 0o111 makes parent execute-only for the owning test user, simulating
	// a hardened 0o711 root-owned parent (e.g. /var/lib) under a non-root user.
	if err := os.Chmod(parent, 0o111); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })

	if err := syncDir(parent); err == nil {
		t.Fatalf("syncDir(%s) unexpectedly succeeded on execute-only directory", parent)
	}

	// First startup with pre-existing data directory (including a trailing slash).
	b1, err := NewRaftBackend(map[string]string{
		"path": dataDir + string(filepath.Separator),
	}, hclog.NewNullLogger())
	if err != nil {
		t.Fatalf("NewRaftBackend(initial) failed under execute-only parent: %v", err)
	}
	if err := b1.(*RaftBackend).Close(); err != nil {
		t.Fatalf("Close(initial): %v", err)
	}

	// Subsequent restart against the already-initialized data directory.
	b2, err := NewRaftBackend(map[string]string{
		"path": dataDir,
	}, hclog.NewNullLogger())
	if err != nil {
		t.Fatalf("NewRaftBackend(restart) failed under execute-only parent: %v", err)
	}
	if err := b2.(*RaftBackend).Close(); err != nil {
		t.Fatalf("Close(restart): %v", err)
	}
}
