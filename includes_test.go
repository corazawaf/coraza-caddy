// Copyright 2025 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package coraza

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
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
	`)
	require.Equal(t, []string{
		"/etc/coraza/rules.conf",
		"/etc/coraza/quoted file.conf",
		"/etc/coraza/rules/*.conf",
	}, got)
}

func TestPoolKeyTracksIncludedFiles(t *testing.T) {
	t.Run("unchanged files keep the key", func(t *testing.T) {
		rules := filepath.Join(t.TempDir(), "rules.conf")
		writeRuleFile(t, rules, "SecRuleEngine On\n")

		m := &corazaModule{Directives: "Include " + rules}
		require.Equal(t, m.computePoolKey(), m.computePoolKey())
	})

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

	t.Run("file added to a glob", func(t *testing.T) {
		dir := t.TempDir()
		writeRuleFile(t, filepath.Join(dir, "a.conf"), "SecRuleEngine On\n")

		m := &corazaModule{Directives: "Include " + filepath.Join(dir, "*.conf")}
		before := m.computePoolKey()

		writeRuleFile(t, filepath.Join(dir, "b.conf"), "SecRequestBodyAccess On\n")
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

	t.Run("missing and embedded files are stable", func(t *testing.T) {
		m := &corazaModule{
			Directives:   "Include @coraza.conf-recommended\nInclude " + filepath.Join(t.TempDir(), "missing.conf"),
			LoadOWASPCRS: true,
		}
		require.Equal(t, m.computePoolKey(), m.computePoolKey())
	})

	t.Run("a file that includes itself", func(t *testing.T) {
		loop := filepath.Join(t.TempDir(), "loop.conf")
		writeRuleFile(t, loop, "Include "+loop+"\n")

		m := &corazaModule{Directives: "Include " + loop}
		require.Equal(t, m.computePoolKey(), m.computePoolKey())
	})
}

func TestProvisionRebuildsWhenIncludedFileChanges(t *testing.T) {
	newCtx := func(t *testing.T) caddy.Context {
		t.Helper()
		ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
		t.Cleanup(cancel)
		return ctx
	}
	rules := filepath.Join(t.TempDir(), "rules.conf")
	writeRuleFile(t, rules, "SecRuleEngine On\n")
	directives := "Include " + rules

	// the first module stays provisioned, like the old config during a reload
	first := &corazaModule{Directives: directives}
	require.NoError(t, first.Provision(newCtx(t)))
	t.Cleanup(func() { _ = first.Cleanup() })

	same := &corazaModule{Directives: directives}
	require.NoError(t, same.Provision(newCtx(t)))
	t.Cleanup(func() { _ = same.Cleanup() })
	require.True(t, first.waf == same.waf, "unchanged files must reuse the pooled WAF")

	writeRuleFile(t, rules, "SecRuleEngine DetectionOnly\n")

	changed := &corazaModule{Directives: directives}
	require.NoError(t, changed.Provision(newCtx(t)))
	t.Cleanup(func() { _ = changed.Cleanup() })
	require.False(t, first.waf == changed.waf, "a changed file must build a new WAF")
}
