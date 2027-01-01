// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package wardeon

import (
	"google.golang.org/protobuf/proto"

	wardeonv1 "github.com/gsoultan/gateon/proto/wardeon/v1"
)

// Batch ceilings. The hub refuses a request over 1 MiB whole; half of that
// leaves room for the envelope and for a hub that lowers its limit, and 256
// events is a batch the hub decodes in one pass.
const (
	maxBatchEvents = 256
	maxBatchBytes  = 512 << 10
	// eventOverhead is what one repeated Event costs in PushRequest beyond
	// its own encoding: the field tag and a length prefix of up to 3 bytes.
	eventOverhead = 4
)

// batch accumulates encoded-size-checked events for one Push.
type batch struct {
	events []*wardeonv1.Event
	bytes  int
}

func newBatch() *batch {
	return &batch{events: make([]*wardeonv1.Event, 0, maxBatchEvents)}
}

// add appends ev and reports whether it fit. An empty batch takes any one
// event, since bound keeps a single event far below maxBatchBytes.
func (b *batch) add(ev *wardeonv1.Event) bool {
	size := proto.Size(ev) + eventOverhead
	if len(b.events) > 0 && (len(b.events) >= maxBatchEvents || b.bytes+size > maxBatchBytes) {
		return false
	}
	b.events = append(b.events, ev)
	b.bytes += size
	return true
}

func (b *batch) len() int { return len(b.events) }

func (b *batch) full() bool { return len(b.events) >= maxBatchEvents }

// reset empties the batch and keeps its backing array.
func (b *batch) reset() {
	clear(b.events)
	b.events = b.events[:0]
	b.bytes = 0
}
