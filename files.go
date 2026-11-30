// Copyright 2025 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package coraza

import (
	"crypto/sha256"
	"io/fs"
	"slices"
	"sync"
)

// diskFS is what fileTracker needs from the file system it wraps. Coraza reads
// rule and data files with ReadFile and expands Include patterns with Glob.
type diskFS interface {
	fs.ReadFileFS
	fs.ReadDirFS
	fs.GlobFS
}

// fileState is what a file looked like when Coraza read it.
type fileState struct {
	sum      [sha256.Size]byte
	readable bool
}

func newFileState(content []byte, err error) fileState {
	if err != nil {
		return fileState{}
	}
	return fileState{sum: sha256.Sum256(content), readable: true}
}

// fileTracker is the file system a WAF is built from. It hands every call to
// the file system it wraps and remembers the content hash of each file Coraza
// read and the result of each glob. That covers the files loaded through
// Include, also nested ones, and the data files of operators such as
// @pmFromFile. A pooled WAF keeps its tracker, so Provision can tell whether
// the WAF would still be built from the same input.
type fileTracker struct {
	fs diskFS

	mu    sync.Mutex
	files map[string]fileState
	globs map[string][]string
}

func newFileTracker(fsys diskFS) *fileTracker {
	return &fileTracker{
		fs:    fsys,
		files: map[string]fileState{},
		globs: map[string][]string{},
	}
}

// Open implements fs.FS. Coraza does not read rule or data files through it.
func (t *fileTracker) Open(name string) (fs.File, error) {
	return t.fs.Open(name)
}

// ReadDir implements fs.ReadDirFS.
func (t *fileTracker) ReadDir(name string) ([]fs.DirEntry, error) {
	return t.fs.ReadDir(name)
}

// ReadFile implements fs.ReadFileFS. A file that cannot be read is remembered
// too, so the WAF is built again once the file is there.
func (t *fileTracker) ReadFile(name string) ([]byte, error) {
	content, err := t.fs.ReadFile(name)

	t.mu.Lock()
	t.files[name] = newFileState(content, err)
	t.mu.Unlock()
	return content, err
}

// Glob implements fs.GlobFS.
func (t *fileTracker) Glob(pattern string) ([]string, error) {
	matches, err := t.fs.Glob(pattern)
	if err == nil {
		t.mu.Lock()
		t.globs[pattern] = matches
		t.mu.Unlock()
	}
	return matches, err
}

// changed reports whether a glob matches other files, or a file has other
// content, than when the WAF was built.
func (t *fileTracker) changed() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	for pattern, matches := range t.globs {
		now, err := t.fs.Glob(pattern)
		if err != nil || !slices.Equal(now, matches) {
			return true
		}
	}
	for name, state := range t.files {
		if newFileState(t.fs.ReadFile(name)) != state {
			return true
		}
	}
	return false
}
