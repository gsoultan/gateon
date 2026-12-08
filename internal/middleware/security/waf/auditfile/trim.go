// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package auditfile

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
)

// trimSuffix names the copy trim writes before it becomes the rotated
// generation, so a crash mid-copy never leaves a half-written name.1.
const trimSuffix = ".1.tmp"

// trim keeps the newest half of an oversized log, from its first whole line,
// as the rotated generation, empties the current file, and reports how many
// bytes it dropped. Run once, at open; the copy is at most half the limit.
func (l *File) trim() (int64, error) {
	kept, err := l.copyTail()
	if err != nil {
		_ = l.dir.Remove(l.name + trimSuffix)
		return 0, err
	}
	if err := l.dir.Rename(l.name+trimSuffix, l.name+RotatedSuffix); err != nil {
		_ = l.dir.Remove(l.name + trimSuffix)
		return 0, fmt.Errorf("keep the newest part of audit log %q: %w", l.name, err)
	}
	dropped := l.size - kept
	if err := l.f.Close(); err != nil {
		return 0, fmt.Errorf("close audit log %q: %w", l.name, err)
	}
	l.f = nil
	f, err := l.dir.OpenFile(l.name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|os.O_APPEND, perm)
	if err != nil {
		return 0, fmt.Errorf("empty audit log %q: %w", l.name, err)
	}
	l.f, l.size = f, 0
	return dropped, nil
}

// copyTail writes the last half bytes of the log, starting at the first line
// that begins inside them, to the trim copy, and returns how many it wrote.
func (l *File) copyTail() (int64, error) {
	src, err := l.dir.OpenFile(l.name, os.O_RDONLY, 0)
	if err != nil {
		return 0, fmt.Errorf("read audit log %q: %w", l.name, err)
	}
	defer src.Close()
	if _, err := src.Seek(l.size-l.half, io.SeekStart); err != nil {
		return 0, fmt.Errorf("seek audit log %q: %w", l.name, err)
	}
	r := bufio.NewReader(io.LimitReader(src, l.half))
	if err := skipLine(r); err != nil {
		return 0, fmt.Errorf("read audit log %q: %w", l.name, err)
	}
	dst, err := l.dir.OpenFile(l.name+trimSuffix, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return 0, fmt.Errorf("write audit log copy %q: %w", l.name, err)
	}
	n, err := io.Copy(dst, r)
	return n, errors.Join(err, dst.Close())
}

// skipLine reads past the next newline, or to the end when there is none.
// The seek lands anywhere in a line, and the part of it before the newline is
// not a record. Whether the seek happened to land on a line's first byte is
// not checked: that costs at most one whole line and keeps this simple.
func skipLine(r *bufio.Reader) error {
	for {
		_, err := r.ReadSlice('\n')
		switch {
		case err == nil, errors.Is(err, io.EOF):
			return nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return err
		}
	}
}
