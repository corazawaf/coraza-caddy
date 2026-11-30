// Copyright 2025 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package coraza

import (
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(content), 0644))
}

func TestFileTracker(t *testing.T) {
	modTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	file := func(content string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(content), ModTime: modTime}
	}
	// read builds a tracker that has expanded *.conf and read rules.conf
	read := func(t *testing.T, fsys fstest.MapFS) *fileTracker {
		t.Helper()
		tracker := newFileTracker(fsys)
		_, err := tracker.Glob("*.conf")
		require.NoError(t, err)
		_, _ = tracker.ReadFile("rules.conf")
		return tracker
	}

	tests := []struct {
		name    string
		before  fstest.MapFS
		change  func(fsys fstest.MapFS)
		changed bool
	}{
		{
			name:   "nothing changed",
			before: fstest.MapFS{"rules.conf": file("SecRuleEngine On\n")},
			change: func(fstest.MapFS) {},
		},
		{
			name:   "file stays missing",
			before: fstest.MapFS{},
			change: func(fstest.MapFS) {},
		},
		{
			name:   "other content with the same size and modification time",
			before: fstest.MapFS{"rules.conf": file(`SecAction "id:1001,phase:1,pass"`)},
			change: func(fsys fstest.MapFS) {
				fsys["rules.conf"] = file(`SecAction "id:1002,phase:1,pass"`)
			},
			changed: true,
		},
		{
			name:    "file removed",
			before:  fstest.MapFS{"rules.conf": file("SecRuleEngine On\n")},
			change:  func(fsys fstest.MapFS) { delete(fsys, "rules.conf") },
			changed: true,
		},
		{
			name:   "missing file appears",
			before: fstest.MapFS{},
			change: func(fsys fstest.MapFS) {
				fsys["rules.conf"] = file("SecRuleEngine On\n")
			},
			changed: true,
		},
		{
			name:   "file added to a glob",
			before: fstest.MapFS{"rules.conf": file("SecRuleEngine On\n")},
			change: func(fsys fstest.MapFS) {
				fsys["more.conf"] = file("SecRequestBodyAccess On\n")
			},
			changed: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tracker := read(t, tt.before)
			tt.change(tt.before)
			require.Equal(t, tt.changed, tracker.changed())
		})
	}

	t.Run("no tracker", func(t *testing.T) {
		var tracker *fileTracker
		require.False(t, tracker.changed())
	})
}
