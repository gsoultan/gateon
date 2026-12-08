// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package telemetry

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cockroachdb/pebble/sstable"
)

// ADR 0113. The store wrote traces in Pebble's default 4 KiB blocks of about
// three traces each: 517 bytes a trace on disk where 32 KiB blocks take 258.
// This reads the tables the store actually wrote, not the options it was
// handed. Snappy is checked too: zstd fails reads in this CGO-free Pebble.
func TestTraceStoreWritesLargeSnappyBlocks(t *testing.T) {
	freshStore(t)
	now := time.Now().UTC()
	req := http.Header{
		"User-Agent": {"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"},
		"Accept":     {"text/html,application/json;q=0.9,*/*;q=0.8"},
	}
	resp := http.Header{"Content-Type": {"application/json"}, "X-Backend": {"b9001"}}
	for i := range 400 {
		RecordTraceDetailed(fmt.Sprintf("trace-%04d", i), "GET /res/item", "svc", "route-1", 1,
			now.Add(time.Duration(i)*time.Millisecond), "200", fmt.Sprintf("/res%d/item/%d", i, i%50),
			"198.18.0.1", "fp", "US", "ua/1", http.MethodGet, "",
			fmt.Sprintf("app.example/res%d/item/%d?page=%d&sort=name", i, i%50, i%10), "", "",
			req, "", resp, "", "", 100, 0, 0, 0, 0)
	}
	FlushTraces()
	s := getStore()
	if err := s.pebble.Flush(); err != nil {
		t.Fatal(err)
	}
	ssts, _ := filepath.Glob(filepath.Join(s.traceDir, "*.sst"))
	if len(ssts) == 0 {
		t.Fatal("the trace store wrote no table")
	}
	for _, p := range ssts {
		props := sstProperties(t, p)
		if props.CompressionName != "Snappy" {
			t.Errorf("%s is compressed with %q, want Snappy", filepath.Base(p), props.CompressionName)
		}
		raw := props.RawKeySize + props.RawValueSize
		if per := raw / max(props.NumDataBlocks, 1); props.NumDataBlocks > 1 && per < traceBlockSize/2 {
			t.Errorf("%s: %d bytes a data block, want blocks near %d", filepath.Base(p), per, traceBlockSize)
		}
	}
}

func sstProperties(t *testing.T, path string) sstable.Properties {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	readable, err := sstable.NewSimpleReadable(f)
	if err != nil {
		t.Fatal(err)
	}
	r, err := sstable.NewReader(readable, sstable.ReaderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	return r.Properties
}
