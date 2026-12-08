// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Package auditfile is an append-only line log with a size bound: the file
// being written and one rotated generation beside it, name.1, together never
// more than the limit (ADR 0112).
//
// The WAF audit log was appended to forever. Nothing rotated it, nothing
// deleted it, and on a default install it took a line for every request the
// WAF saw -- about 1.9 GB a day at 100 requests a second.
package auditfile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
)

// Dir is where the log lives. *os.Root satisfies it, which is how a route's
// confined audit log keeps every open, rename and removal inside the audit
// directory; OSDir is the unconfined one, for a path an administrator chose.
type Dir interface {
	OpenFile(name string, flag int, perm os.FileMode) (*os.File, error)
	Rename(oldname, newname string) error
	Remove(name string) error
}

// OSDir resolves names against the process's working directory, as os does.
type OSDir struct{}

// OpenFile is os.OpenFile.
func (OSDir) OpenFile(name string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(name, flag, perm) // #nosec G304 -- an administrator's audit_log_path, not request input
}

// Rename is os.Rename.
func (OSDir) Rename(oldname, newname string) error { return os.Rename(oldname, newname) }

// Remove is os.Remove.
func (OSDir) Remove(name string) error { return os.Remove(name) }

// perm is 0600: the log is captured attack traffic, read and written by the
// gateway's own user and nobody else.
const perm = 0o600

// RotatedSuffix names the one older generation kept beside the log.
const RotatedSuffix = ".1"

// File is a size-bounded append-only log. It is safe for concurrent use.
type File struct {
	mu   sync.Mutex
	dir  Dir
	name string
	f    *os.File
	size int64
	// half is the most the current file holds before it is rotated: half the
	// limit, so it and the rotated generation together stay within it. Zero
	// means unbounded.
	half int64
	// closer is closed with the file: the *os.Root a confined log was opened
	// through, which has to outlive every rotation.
	closer io.Closer
}

// Options are what Open needs beyond the directory and name.
type Options struct {
	// Limit bounds the log and its rotated generation together, in bytes.
	// Zero or less is no bound.
	Limit int64
	// Closer, when set, is closed by Close after the file.
	Closer io.Closer
}

// Open opens name in dir for appending, creating it. A file already over the
// limit's half -- one written before the bound existed -- is trimmed at once:
// its newest half becomes the rotated generation and the rest is dropped, so
// an upgrade gives the disk back instead of keeping the old file as one more
// generation. The second result is how many bytes were dropped.
func Open(dir Dir, name string, o Options) (*File, int64, error) {
	l := &File{dir: dir, name: name, half: max(o.Limit, 0) / 2, closer: o.Closer}
	if err := l.open(); err != nil {
		return nil, 0, err
	}
	if l.half == 0 || l.size <= l.half {
		return l, 0, nil
	}
	dropped, err := l.trim()
	if err != nil {
		_ = l.Close()
		return nil, 0, err
	}
	return l, dropped, nil
}

func (l *File) open() error {
	f, err := l.dir.OpenFile(l.name, os.O_CREATE|os.O_WRONLY|os.O_APPEND, perm)
	if err != nil {
		return fmt.Errorf("open audit log %q: %w", l.name, err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("stat audit log %q: %w", l.name, err)
	}
	l.f, l.size = f, st.Size()
	return nil
}

// Write appends p, rotating first when p would take the current file past
// half the limit. A single line longer than that is still written whole: a
// record cut in half is worse than one over-long file.
func (l *File) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return 0, os.ErrClosed
	}
	if l.half > 0 && l.size > 0 && l.size+int64(len(p)) > l.half {
		if err := l.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := l.f.Write(p)
	l.size += int64(n)
	return n, err
}

// rotate moves the current file to the rotated generation, replacing the one
// there, and starts an empty one.
func (l *File) rotate() error {
	if err := l.f.Close(); err != nil {
		return fmt.Errorf("close audit log %q: %w", l.name, err)
	}
	l.f = nil
	if err := l.dir.Rename(l.name, l.name+RotatedSuffix); err != nil {
		// Still reopen, so the log keeps writing; the bound is what failed.
		if oerr := l.open(); oerr != nil {
			return errors.Join(err, oerr)
		}
		return fmt.Errorf("rotate audit log %q: %w", l.name, err)
	}
	return l.open()
}

// Close closes the file and the directory it was opened through.
func (l *File) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	var err error
	if l.f != nil {
		err = l.f.Close()
		l.f = nil
	}
	if l.closer != nil {
		err = errors.Join(err, l.closer.Close())
		l.closer = nil
	}
	return err
}
