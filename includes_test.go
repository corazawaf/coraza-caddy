// Copyright 2025 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package coraza

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func writeRuleFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(content), 0644))
}

func TestIncludeArgs(t *testing.T) {
	got := includeArgs(`
		# Include /commented/out.conf
		SecRuleEngine On
		Include /etc/coraza/rules.conf
		include "/etc/coraza/quoted file.conf"
		INCLUDE   /etc/coraza/rules/*.conf
		SecRule ARGS "@contains include" "id:1,phase:1,pass"
		Include
		Include \
			/etc/coraza/continued.conf
		SecRule ARGS "@rx x" \
			"id:2,phase:1,pass"
		SecDataset names ` + "`" + `
			Include /inside/a/dataset.conf
		` + "`" + `
		Include /etc/coraza/last.conf
	`)
	require.Equal(t, []string{
		"/etc/coraza/rules.conf",
		"/etc/coraza/quoted file.conf",
		"/etc/coraza/rules/*.conf",
		"/etc/coraza/continued.conf",
		"/etc/coraza/last.conf",
	}, got)
}

func TestPoolKeyTracksIncludedFiles(t *testing.T) {
	t.Run("changed content", func(t *testing.T) {
		rules := filepath.Join(t.TempDir(), "rules.conf")
		writeRuleFile(t, rules, "SecRuleEngine On\n")

		m := &corazaModule{Directives: "SecRuleEngine On\nInclude " + rules}
		before := m.computePoolKey()

		writeRuleFile(t, rules, "SecRuleEngine DetectionOnly\n")
		require.NotEqual(t, before, m.computePoolKey())
	})

	t.Run("same size, newer modification time", func(t *testing.T) {
		rules := filepath.Join(t.TempDir(), "rules.conf")
		writeRuleFile(t, rules, "SecRuleEngine On\n")
		old := time.Now().Add(-time.Hour)
		require.NoError(t, os.Chtimes(rules, old, old))

		m := &corazaModule{Directives: "Include " + rules}
		before := m.computePoolKey()

		writeRuleFile(t, rules, "SecRuleEngine On\n")
		now := time.Now()
		require.NoError(t, os.Chtimes(rules, now, now))
		require.NotEqual(t, before, m.computePoolKey())
	})

	t.Run("nested include with a relative path", func(t *testing.T) {
		dir := t.TempDir()
		main := filepath.Join(dir, "main.conf")
		nested := filepath.Join(dir, "nested.conf")
		writeRuleFile(t, main, "Include nested.conf\n")
		writeRuleFile(t, nested, "SecRuleEngine On\n")

		m := &corazaModule{Directives: "Include " + main}
		before := m.computePoolKey()

		writeRuleFile(t, nested, "SecRuleEngine DetectionOnly\n")
		require.NotEqual(t, before, m.computePoolKey())
	})

	t.Run("include continued on the next line", func(t *testing.T) {
		rules := filepath.Join(t.TempDir(), "rules.conf")
		writeRuleFile(t, rules, "SecRuleEngine On\n")

		m := &corazaModule{Directives: "Include \\\n" + rules}
		before := m.computePoolKey()

		writeRuleFile(t, rules, "SecRuleEngine DetectionOnly\n")
		require.NotEqual(t, before, m.computePoolKey())
	})

	t.Run("file added to a glob", func(t *testing.T) {
		dir := t.TempDir()
		writeRuleFile(t, filepath.Join(dir, "a.conf"), "SecRuleEngine On\n")

		m := &corazaModule{Directives: "Include " + filepath.Join(dir, "*.conf")}
		before := m.computePoolKey()

		writeRuleFile(t, filepath.Join(dir, "b.conf"), "SecRequestBodyAccess On\n")
		require.NotEqual(t, before, m.computePoolKey())
	})

	t.Run("every file of a large glob", func(t *testing.T) {
		dir := t.TempDir()
		for i := range maxIncludeDirectives + 20 {
			writeRuleFile(t, filepath.Join(dir, fmt.Sprintf("%03d.conf", i)), "SecRuleEngine On\n")
		}
		last := filepath.Join(dir, fmt.Sprintf("%03d.conf", maxIncludeDirectives+19))

		m := &corazaModule{Directives: "Include " + filepath.Join(dir, "*.conf")}
		before := m.computePoolKey()

		writeRuleFile(t, last, "SecRuleEngine DetectionOnly\n")
		require.NotEqual(t, before, m.computePoolKey())
	})

	t.Run("deprecated include field", func(t *testing.T) {
		rules := filepath.Join(t.TempDir(), "rules.conf")
		writeRuleFile(t, rules, "SecRuleEngine On\n")

		m := &corazaModule{Include: []string{rules}}
		before := m.computePoolKey()

		writeRuleFile(t, rules, "SecRuleEngine DetectionOnly\n")
		require.NotEqual(t, before, m.computePoolKey())
	})

	t.Run("missing file is tracked by name until it exists", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing.conf")

		// the embedded file is never on disk, so only its name is hashed
		m := &corazaModule{
			Directives:   "Include @coraza.conf-recommended\nInclude " + missing,
			LoadOWASPCRS: true,
		}
		before := m.computePoolKey()
		require.Equal(t, before, m.computePoolKey())

		writeRuleFile(t, missing, "SecRuleEngine On\n")
		require.NotEqual(t, before, m.computePoolKey())
	})

	t.Run("a file that includes itself is followed once", func(t *testing.T) {
		dir := t.TempDir()
		loop := filepath.Join(dir, "loop.conf")
		other := filepath.Join(dir, "other.conf")
		writeRuleFile(t, loop, "Include "+loop+"\nInclude other.conf\n")
		writeRuleFile(t, other, "SecRuleEngine On\n")

		m := &corazaModule{Directives: "Include " + loop}
		before := m.computePoolKey()

		// the walk ends, and still reaches the file listed after the loop
		writeRuleFile(t, other, "SecRuleEngine DetectionOnly\n")
		require.NotEqual(t, before, m.computePoolKey())
	})
}

func TestIncludeScansStayBounded(t *testing.T) {
	rules := filepath.Join(t.TempDir(), "rules.conf")
	writeRuleFile(t, rules, "Include other.conf\n")

	includeScans.Lock()
	clear(includeScans.byPath)
	for i := range maxIncludeScans {
		includeScans.byPath[fmt.Sprintf("old-%d.conf", i)] = scannedInclude{}
	}
	includeScans.Unlock()

	require.Equal(t, []string{"other.conf"}, nestedIncludes(rules, 19, 1))

	includeScans.Lock()
	defer includeScans.Unlock()
	require.Len(t, includeScans.byPath, 1)
	require.Contains(t, includeScans.byPath, rules)
}
