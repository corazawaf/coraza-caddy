// Copyright 2025 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package coraza

import (
	"os"
	"path/filepath"
	"testing"

	mergefsio "github.com/jcchavezs/mergefs/io"
	"github.com/stretchr/testify/require"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(content), 0644))
}

func TestFileTracker(t *testing.T) {
	// read builds a tracker that has read rules.conf and expanded *.conf
	read := func(t *testing.T, dir string) *fileTracker {
		t.Helper()
		tracker := newFileTracker(mergefsio.OSFS)
		_, err := tracker.Glob(filepath.Join(dir, "*.conf"))
		require.NoError(t, err)
		_, _ = tracker.ReadFile(filepath.Join(dir, "rules.conf"))
		return tracker
	}

	t.Run("nothing changed", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "rules.conf"), "SecRuleEngine On\n")

		require.False(t, read(t, dir).changed())
	})

	t.Run("no tracker", func(t *testing.T) {
		var tracker *fileTracker
		require.False(t, tracker.changed())
	})

	t.Run("other content with the same size and modification time", func(t *testing.T) {
		dir := t.TempDir()
		rules := filepath.Join(dir, "rules.conf")
		writeFile(t, rules, `SecAction "id:1001,phase:1,pass"`+"\n")
		info, err := os.Stat(rules)
		require.NoError(t, err)
		tracker := read(t, dir)

		writeFile(t, rules, `SecAction "id:1002,phase:1,pass"`+"\n")
		require.NoError(t, os.Chtimes(rules, info.ModTime(), info.ModTime()))
		require.True(t, tracker.changed())
	})

	t.Run("file removed", func(t *testing.T) {
		dir := t.TempDir()
		rules := filepath.Join(dir, "rules.conf")
		writeFile(t, rules, "SecRuleEngine On\n")
		tracker := read(t, dir)

		require.NoError(t, os.Remove(rules))
		require.True(t, tracker.changed())
	})

	t.Run("missing file", func(t *testing.T) {
		dir := t.TempDir()
		tracker := read(t, dir)
		require.False(t, tracker.changed(), "a file that stays missing is no change")

		// the glob does not match it, so this is the read that notices
		writeFile(t, filepath.Join(dir, "rules.conf"), "SecRuleEngine On\n")
		delete(tracker.globs, filepath.Join(dir, "*.conf"))
		require.True(t, tracker.changed())
	})

	t.Run("file added to a glob", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "rules.conf"), "SecRuleEngine On\n")
		tracker := read(t, dir)

		writeFile(t, filepath.Join(dir, "more.conf"), "SecRequestBodyAccess On\n")
		require.True(t, tracker.changed())
	})
}
