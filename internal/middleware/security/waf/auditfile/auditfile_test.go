// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package auditfile

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func line(i int) []byte {
	return fmt.Appendf(nil, "{\"n\":%06d,\"pad\":%q}\n", i, strings.Repeat("x", 80))
}

func fileSize(t *testing.T, p string) int64 {
	t.Helper()
	st, err := os.Stat(p)
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return st.Size()
}

// The log and its rotated generation never exceed the limit together, however
// much is written, and both hold only whole lines.
func TestWriteStaysWithinLimit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "route_audit.log")
	const limit = 8 << 10
	l, _, err := Open(OSDir{}, p, Options{Limit: limit})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2000 {
		if _, err := l.Write(line(i)); err != nil {
			t.Fatal(err)
		}
		if got := fileSize(t, p) + fileSize(t, p+RotatedSuffix); got > limit {
			t.Fatalf("after line %d the log holds %d bytes, over the %d limit", i, got, limit)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{p, p + RotatedSuffix} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, ln := range bytes.Split(bytes.TrimSuffix(b, []byte("\n")), []byte("\n")) {
			if !bytes.HasPrefix(ln, []byte(`{"n":`)) || !bytes.HasSuffix(ln, []byte(`"}`)) {
				t.Fatalf("%s holds a partial line %q", filepath.Base(f), ln)
			}
		}
	}
	// The newest line is in the current file: rotation never loses the tail.
	if b, _ := os.ReadFile(p); !bytes.Contains(b, line(1999)) {
		t.Fatal("the last line written is not in the log")
	}
}

// A log left over from before the bound is cut to its newest half at open,
// so upgrading gives the disk back.
func TestOpenTrimsAnOversizedLog(t *testing.T) {
	p := filepath.Join(t.TempDir(), "gateon-global-waf_audit.log")
	var old bytes.Buffer
	for i := range 1000 {
		old.Write(line(i))
	}
	if err := os.WriteFile(p, old.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	const limit = 16 << 10
	l, dropped, err := Open(OSDir{}, p, Options{Limit: limit})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if fileSize(t, p) != 0 {
		t.Fatalf("current file holds %d bytes after the trim, want 0", fileSize(t, p))
	}
	kept := fileSize(t, p+RotatedSuffix)
	if kept == 0 || kept > limit/2 {
		t.Fatalf("rotated generation holds %d bytes, want (0, %d]", kept, limit/2)
	}
	if dropped+kept != int64(old.Len()) {
		t.Fatalf("dropped %d + kept %d != original %d", dropped, kept, old.Len())
	}
	b, _ := os.ReadFile(p + RotatedSuffix)
	if !bytes.HasSuffix(b, line(999)) || !bytes.HasPrefix(b, []byte(`{"n":`)) {
		t.Fatal("the trim did not keep the newest whole lines")
	}
	if _, err := os.Stat(p + trimSuffix); !os.IsNotExist(err) {
		t.Fatal("the trim left its temporary copy behind")
	}
}

// Rotation works through an *os.Root, which is how a route's confined log is
// opened, and never leaves the directory.
func TestRotateThroughRoot(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(root, "team/r.log", Options{Limit: 1 << 10, Closer: root}); err == nil {
		t.Fatal("opening under a missing subdirectory should fail; the caller creates it")
	}
	if err := root.Mkdir("team", 0o750); err != nil {
		t.Fatal(err)
	}
	l, _, err := Open(root, "team/r.log", Options{Limit: 1 << 10, Closer: root})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 50 {
		if _, err := l.Write(line(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if fileSize(t, filepath.Join(dir, "team", "r.log"+RotatedSuffix)) == 0 {
		t.Fatal("no rotation happened through the root")
	}
}

// No limit means no rotation, which is what GATEON_WAF_AUDIT_LOG_MAX_MB=0 asks for.
func TestNoLimitNeverRotates(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	l, _, err := Open(OSDir{}, p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 500 {
		_, _ = l.Write(line(i))
	}
	_ = l.Close()
	if _, err := os.Stat(p + RotatedSuffix); !os.IsNotExist(err) {
		t.Fatal("an unbounded log rotated")
	}
}

func TestConcurrentWritesKeepLinesWhole(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.log")
	l, _, err := Open(OSDir{}, p, Options{Limit: 64 << 10})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Go(func() {
			for i := range 300 {
				_, _ = l.Write(line(w*1000 + i))
			}
		})
	}
	wg.Wait()
	_ = l.Close()
	if got := fileSize(t, p) + fileSize(t, p+RotatedSuffix); got > 64<<10 {
		t.Fatalf("log holds %d bytes over its limit", got)
	}
	if _, err := l.Write(line(0)); err == nil {
		t.Fatal("a closed log accepted a write")
	}
}
