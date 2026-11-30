// Copyright 2025 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package coraza

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// maxIncludeDirectives mirrors the Coraza parser, which refuses to build a WAF
// with more Include directives than this. Files matched by a glob do not count.
const maxIncludeDirectives = 100

// maxIncludeScans bounds includeScans. The cache is emptied when it is full,
// so paths that are no longer included do not stay in memory forever.
const maxIncludeScans = 4096

// scannedInclude remembers which files a rule file includes, together with
// the size and modification time the file had when it was read.
type scannedInclude struct {
	size    int64
	modTime int64
	nested  []string
}

// includeScans caches scannedInclude by file path. Every site usually includes
// the same rule files, so each one is read once per change instead of once per
// site on every config load.
var includeScans = struct {
	sync.Mutex
	byPath map[string]scannedInclude
}{byPath: map[string]scannedInclude{}}

// fingerprintIncludes writes the path, size and modification time of every
// file the configuration loads through Include to h, following nested Include
// directives. The result becomes part of the pool key, so a WAF is not reused
// after one of its rule files changed.
//
// Files that cannot be read from disk, such as the embedded CRS files, are
// recorded by name only. Files referenced by operators, like @pmFromFile data
// files, are not tracked.
func fingerprintIncludes(h io.Writer, directives string, includes []string) {
	f := &includeFingerprinter{h: h, seen: map[string]struct{}{}}
	for _, arg := range includeArgs(directives) {
		f.directive(arg, "")
	}
	for _, inc := range includes {
		f.files(inc, "")
	}
}

type includeFingerprinter struct {
	h          io.Writer
	seen       map[string]struct{}
	directives int
}

// directive handles one Include directive found in dir.
func (f *includeFingerprinter) directive(arg, dir string) {
	if f.directives >= maxIncludeDirectives {
		return
	}
	f.directives++
	f.files(arg, dir)
}

// files resolves an Include argument the way the Coraza parser does: a pattern
// with * is expanded as a glob, any other relative path is taken from the
// directory of the file that includes it. Every resulting file is recorded.
func (f *includeFingerprinter) files(arg, dir string) {
	var files []string
	if strings.Contains(arg, "*") {
		// a bad pattern is reported by the parser when the WAF is built
		files, _ = filepath.Glob(arg)
	} else {
		if !filepath.IsAbs(arg) && !strings.HasPrefix(arg, "/") {
			arg = filepath.Join(dir, arg)
		}
		files = []string{arg}
	}

	for _, file := range files {
		info, err := os.Stat(file)
		if err != nil || info.IsDir() {
			fmt.Fprintf(f.h, "%s\x00-\x00", file)
			continue
		}
		size, modTime := info.Size(), info.ModTime().UnixNano()
		fmt.Fprintf(f.h, "%s\x00%d\x00%d\x00", file, size, modTime)

		// a file is followed once, also when it includes itself
		if _, ok := f.seen[file]; ok {
			continue
		}
		f.seen[file] = struct{}{}

		for _, nested := range nestedIncludes(file, size, modTime) {
			f.directive(nested, filepath.Dir(file))
		}
	}
}

// nestedIncludes returns the Include arguments found in file, reading it only
// when it changed since the last call.
func nestedIncludes(file string, size, modTime int64) []string {
	includeScans.Lock()
	s, ok := includeScans.byPath[file]
	includeScans.Unlock()
	if ok && s.size == size && s.modTime == modTime {
		return s.nested
	}

	content, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	nested := includeArgs(string(content))

	includeScans.Lock()
	if len(includeScans.byPath) >= maxIncludeScans {
		clear(includeScans.byPath)
	}
	includeScans.byPath[file] = scannedInclude{size: size, modTime: modTime, nested: nested}
	includeScans.Unlock()
	return nested
}

// includeArgs returns the argument of every Include directive in data. Lines
// are put together the way the Coraza parser does it: a trailing backslash
// continues the directive on the next line, and a block opened by a backtick
// at the end of a line runs until a line that starts with one.
func includeArgs(data string) []string {
	var args []string
	var directive strings.Builder
	inBackticks := false
	for line := range strings.Lines(data) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		last := line[len(line)-1]

		if !inBackticks && last == '`' {
			inBackticks = true
		} else if inBackticks && line[0] == '`' {
			inBackticks = false
		}
		if inBackticks {
			directive.WriteString(line)
			directive.WriteString("\n")
			continue
		}

		if last == '\\' {
			directive.WriteString(strings.TrimSuffix(line, "\\"))
			continue
		}
		directive.WriteString(line)
		if arg, ok := includeArg(directive.String()); ok {
			args = append(args, arg)
		}
		directive.Reset()
	}
	return args
}

// includeArg returns the file argument when line is an Include directive.
func includeArg(line string) (string, bool) {
	name, opts, _ := strings.Cut(line, " ")
	if !strings.EqualFold(name, "include") {
		return "", false
	}
	if len(opts) >= 3 && opts[0] == '"' && opts[len(opts)-1] == '"' {
		opts = strings.Trim(opts, `"`)
	}
	opts = strings.TrimSpace(opts)
	return opts, opts != ""
}
