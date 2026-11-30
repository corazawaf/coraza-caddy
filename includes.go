// Copyright 2025 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package coraza

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// maxFingerprintedIncludes mirrors the include limit of the Coraza parser and
// stops a file that includes itself from being followed forever.
const maxFingerprintedIncludes = 100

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
var includeScans sync.Map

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
		f.add(arg, "")
	}
	for _, inc := range includes {
		f.add(inc, "")
	}
}

type includeFingerprinter struct {
	h     io.Writer
	seen  map[string]struct{}
	count int
}

// add resolves an Include argument the way the Coraza parser does: a pattern
// with * is expanded as a glob, any other relative path is taken from the
// directory of the file that includes it.
func (f *includeFingerprinter) add(arg, dir string) {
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
		if f.count >= maxFingerprintedIncludes {
			return
		}
		f.count++

		info, err := os.Stat(file)
		if err != nil || info.IsDir() {
			fmt.Fprintf(f.h, "%s\x00-\x00", file)
			continue
		}
		size, modTime := info.Size(), info.ModTime().UnixNano()
		fmt.Fprintf(f.h, "%s\x00%d\x00%d\x00", file, size, modTime)

		if _, ok := f.seen[file]; ok {
			continue
		}
		f.seen[file] = struct{}{}

		for _, nested := range nestedIncludes(file, size, modTime) {
			f.add(nested, filepath.Dir(file))
		}
	}
}

// nestedIncludes returns the Include arguments found in file, reading it only
// when it changed since the last call.
func nestedIncludes(file string, size, modTime int64) []string {
	if v, ok := includeScans.Load(file); ok {
		if s := v.(scannedInclude); s.size == size && s.modTime == modTime {
			return s.nested
		}
	}
	content, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	nested := includeArgs(string(content))
	includeScans.Store(file, scannedInclude{size: size, modTime: modTime, nested: nested})
	return nested
}

// includeArgs returns the argument of every Include directive in data.
func includeArgs(data string) []string {
	var args []string
	scanner := bufio.NewScanner(strings.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		directive, opts, _ := strings.Cut(line, " ")
		if !strings.EqualFold(directive, "include") {
			continue
		}
		opts = strings.TrimSpace(opts)
		if len(opts) >= 3 && opts[0] == '"' && opts[len(opts)-1] == '"' {
			opts = strings.Trim(opts, `"`)
		}
		if opts != "" {
			args = append(args, opts)
		}
	}
	return args
}
