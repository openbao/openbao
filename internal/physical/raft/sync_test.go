// Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
// SPDX-License-Identifier: MPL-2.0

package raft

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestSyncDir(t *testing.T) {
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
	dir := t.TempDir()
	const id = "node-123"
	if err := writeNodeID(dir, id); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "node-id"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != id {
		t.Fatalf("node-id = %q, want %q", got, id)
	}
}

func TestEnsurePathSyncsNestedParents(t *testing.T) {
	orig := syncDirFunc
	var synced []string
	syncDirFunc = func(path string) error {
		synced = append(synced, path)
		return orig(path)
	}
	t.Cleanup(func() { syncDirFunc = orig })

	base := t.TempDir()
	nested := filepath.Join(base, "a", "b", "c")
	if err := EnsurePath(nested, true); err != nil {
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

	synced = nil
	base2 := t.TempDir()
	filePath := filepath.Join(base2, "x", "y", "file.db")
	if err := EnsurePath(filePath, false); err != nil {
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
