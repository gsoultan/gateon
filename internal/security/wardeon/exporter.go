// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package wardeon

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"

	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
	wardeonv1 "github.com/gsoultan/gateon/proto/wardeon/v1"
)

// Timing. A batch goes out when it is full or when its first event has
// waited flushInterval, whichever is first.
const (
	flushInterval = 2 * time.Second
	minBackoff    = time.Second
	maxBackoff    = 30 * time.Second
	// shutdownFlush bounds the last delivery when the gateway stops, so a
	// hub that is down cannot hold up the shutdown.
	shutdownFlush = 5 * time.Second
	minQueueSize  = 16
)

// Exporter queues events and sends them to the configured hub in batches.
// It is safe for concurrent use: Ship from any goroutine, Apply from the
// config listener, and Run on exactly one goroutine of its own.
type Exporter struct {
	queue chan Event
	// hub is the configured hub, or nil while export is off. Ship reads it
	// to decide whether to queue at all; only Apply writes it.
	hub atomic.Pointer[hub]
	// applyMu serialises Apply, so two config saves cannot both build a hub.
	applyMu sync.Mutex
	// changed wakes the worker after Apply, so a batch waiting out a backoff
	// against a hub that is gone is retried against the new one at once.
	changed chan struct{}

	// flushEvery and firstBackoff are flushInterval and minBackoff; fields
	// so a test can run the worker without waiting seconds.
	flushEvery, firstBackoff time.Duration

	enqueued, shipped, dropped, rejected, failures atomic.Int64
	lastError                                      atomic.Pointer[string]
	lastErrorAt, lastShippedAt                     atomic.Int64
}

// New returns an exporter whose queue holds queueSize events. It sends
// nothing until Apply gives it a hub.
func New(queueSize int) *Exporter {
	if queueSize < minQueueSize {
		queueSize = minQueueSize
	}
	return &Exporter{
		queue:        make(chan Event, queueSize),
		changed:      make(chan struct{}, 1),
		flushEvery:   flushInterval,
		firstBackoff: minBackoff,
	}
}

// Apply puts c in force: a hub built from it, or none when export is off.
// Settings equal to those in force keep the hub, and its connections.
func (x *Exporter) Apply(c *gateonv1.WardeonConfig) {
	x.applyMu.Lock()
	defer x.applyMu.Unlock()
	s, on := SettingsFrom(c)
	old := x.hub.Load()
	switch {
	case !on && old == nil:
		return
	case on && old.same(s):
		return
	case on:
		x.hub.Store(newHub(s))
	default:
		x.hub.Store(nil)
	}
	old.close()
	select {
	case x.changed <- struct{}{}:
	default:
	}
}

// Enabled reports whether a hub is configured.
func (x *Exporter) Enabled() bool { return x != nil && x.hub.Load() != nil }

// Ship queues e for the hub. It never blocks: with export off it does
// nothing, and with the queue full it drops e and counts it.
func (x *Exporter) Ship(e Event) {
	if !x.Enabled() {
		return
	}
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.bound()
	select {
	case x.queue <- e:
		x.enqueued.Add(1)
	default:
		x.dropped.Add(1)
	}
}

// Run sends queued events until ctx ends, then makes one bounded attempt to
// deliver what is left.
func (x *Exporter) Run(ctx context.Context) {
	b := newBatch()
	timer := time.NewTimer(x.flushEvery)
	timer.Stop()
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			x.flushOnShutdown(ctx, b)
			return
		case e := <-x.queue:
			x.collect(ctx, b, e, timer)
		case <-timer.C:
			x.deliver(ctx, b)
		case <-x.changed:
			if !x.Enabled() {
				x.discard(b)
			}
		}
	}
}

// collect adds e to b, sending b first when e does not fit and after when b
// is full, and starts the flush timer for a batch's first event.
func (x *Exporter) collect(ctx context.Context, b *batch, e Event, timer *time.Timer) {
	ev := e.toProto()
	if !b.add(ev) {
		x.deliver(ctx, b)
		b.add(ev)
	}
	if b.full() {
		timer.Stop()
		x.deliver(ctx, b)
		return
	}
	if b.len() == 1 {
		timer.Reset(x.flushEvery)
	}
}

// deliver sends b until the hub takes it, refuses it as malformed, export
// is turned off, or ctx ends, and leaves b empty. It retries a failed batch
// as is, as the hub asks, with a backoff; meanwhile new events wait in the
// queue and are dropped once it is full, so a hub that is down costs a
// bounded amount of memory and nothing on the request path.
func (x *Exporter) deliver(ctx context.Context, b *batch) {
	if b.len() == 0 {
		return
	}
	defer b.reset()
	backoff := x.firstBackoff
	for {
		h := x.hub.Load()
		if h == nil {
			x.dropped.Add(int64(b.len()))
			return
		}
		err := x.send(ctx, h, b.events)
		if err == nil || !retryable(err) {
			return
		}
		select {
		case <-ctx.Done():
			x.dropped.Add(int64(b.len()))
			return
		case <-x.changed:
			backoff = x.firstBackoff
		case <-time.After(backoff):
			backoff = min(backoff*2, maxBackoff)
		}
	}
}

// send pushes events to h once and counts the outcome. A batch the hub
// finds too large is split and each half sent, which only happens when the
// hub's limit is below this exporter's.
func (x *Exporter) send(ctx context.Context, h *hub, events []*wardeonv1.Event) error {
	err := h.push(ctx, events)
	switch {
	case err == nil:
		x.shipped.Add(int64(len(events)))
		x.lastShippedAt.Store(time.Now().UnixNano())
		return nil
	case connect.CodeOf(err) == connect.CodeResourceExhausted && len(events) > 1:
		// Each half is sent once and settled here: retrying the whole batch
		// after one half was taken would send that half twice.
		mid := len(events) / 2
		x.settle(x.send(ctx, h, events[:mid]), mid)
		x.settle(x.send(ctx, h, events[mid:]), len(events)-mid)
		return nil
	}
	x.failures.Add(1)
	msg := describe(err)
	x.lastError.Store(&msg)
	x.lastErrorAt.Store(time.Now().UnixNano())
	if !retryable(err) {
		x.rejected.Add(int64(len(events)))
	}
	return err
}

// retryable reports whether a refused batch may succeed if sent again as
// is. A malformed batch never will, and one event over the hub's limit on
// its own cannot be split further.
func retryable(err error) bool {
	switch connect.CodeOf(err) {
	case connect.CodeInvalidArgument, connect.CodeResourceExhausted, connect.CodeUnimplemented:
		return false
	default:
		return true
	}
}

// discard drops what is batched and queued after export is turned off.
func (x *Exporter) discard(b *batch) {
	n := b.len()
	b.reset()
	for {
		select {
		case <-x.queue:
			n++
		default:
			x.dropped.Add(int64(n))
			return
		}
	}
}

// flushOnShutdown makes one attempt, bounded by shutdownFlush, to deliver
// the batch in hand and whatever is still queued.
//
// parent has already ended; its values are kept and its cancellation is not.
func (x *Exporter) flushOnShutdown(parent context.Context, b *batch) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), shutdownFlush)
	defer cancel()
	h := x.hub.Load()
	if h == nil {
		x.discard(b)
		return
	}
	for {
		select {
		case e := <-x.queue:
			if ev := e.toProto(); !b.add(ev) {
				x.sendOnce(ctx, h, b)
				b.add(ev)
			}
		default:
			x.sendOnce(ctx, h, b)
			return
		}
	}
}

func (x *Exporter) sendOnce(ctx context.Context, h *hub, b *batch) {
	if b.len() == 0 {
		return
	}
	x.settle(x.send(ctx, h, b.events), b.len())
	b.reset()
}

// settle counts n events as dropped when a send that will not be retried
// failed in a way a retry could have fixed. A refusal is already counted as
// rejected by send.
func (x *Exporter) settle(err error, n int) {
	if err != nil && retryable(err) {
		x.dropped.Add(int64(n))
	}
}

// describe says what went wrong in words an operator can act on. The
// dashboard shows it, so it names the cause and never carries the raw error,
// which may quote whatever the far end answered.
func describe(err error) string {
	switch connect.CodeOf(err) {
	case connect.CodeUnauthenticated, connect.CodePermissionDenied:
		return "The hub refused the token. Check the token on this card and the one the hub expects."
	case connect.CodeInvalidArgument:
		return "The hub refused a batch as malformed, and it was not sent again. Check that the hub runs a Wardeon version that accepts this gateway's events."
	case connect.CodeResourceExhausted:
		return "The hub refused an event as too large, and it was not sent again."
	case connect.CodeUnimplemented, connect.CodeNotFound:
		return "The URL answered, but not as a Wardeon hub. Check the hub URL."
	case connect.CodeDeadlineExceeded:
		return "The hub did not answer in time. Events are kept and sent again."
	case connect.CodeUnavailable:
		return "The hub could not be reached. Events are kept and sent again."
	default:
		return "The hub answered with an error. Events are kept and sent again."
	}
}
