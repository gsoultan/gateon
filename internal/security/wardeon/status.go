// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package wardeon

import (
	"sync/atomic"
	"time"
)

// Stats counts events through the exporter since the gateway started.
type Stats struct {
	// Enqueued events were taken into the queue.
	Enqueued int64 `json:"enqueued"`
	// Shipped events the hub accepted.
	Shipped int64 `json:"shipped"`
	// Dropped events were lost to a full queue, to export being turned off
	// while they waited, or to a shutdown the hub did not answer in time.
	Dropped int64 `json:"dropped"`
	// Rejected events were in a batch the hub refused as malformed. Sending
	// it again would not help, so it is not.
	Rejected int64 `json:"rejected"`
	// Failures counts failed Push calls, each retried unless rejected.
	Failures int64 `json:"failures"`
}

// Status is what the dashboard shows of the exporter. It never carries the
// token.
type Status struct {
	Enabled   bool   `json:"enabled"`
	URL       string `json:"url,omitzero"`
	Sender    string `json:"sender,omitzero"`
	QueueSize int    `json:"queueSize"`
	Queued    int    `json:"queued"`
	Stats     Stats  `json:"stats"`
	// LastError is the most recent failed Push, kept after later successes
	// so an intermittent hub is visible; LastErrorAt says how recent.
	LastError     string    `json:"lastError,omitzero"`
	LastErrorAt   time.Time `json:"lastErrorAt,omitzero"`
	LastShippedAt time.Time `json:"lastShippedAt,omitzero"`
	// Blocking is how the hub blocks addresses here.
	Blocking BlockingStatus `json:"blocking"`
}

// BlockingStatus is what the dashboard shows of the Blocker.
type BlockingStatus struct {
	Enabled bool `json:"enabled"`
	// Standing is how many addresses the hub has blocked here now, as of the
	// last look; Blocked and Refused count since the gateway started.
	Standing int64 `json:"standing"`
	Blocked  int64 `json:"blocked"`
	Refused  int64 `json:"refused"`
	// LastError is the most recent failure, kept as the exporter's is.
	LastError    string    `json:"lastError,omitzero"`
	LastErrorAt  time.Time `json:"lastErrorAt,omitzero"`
	LastAnswerAt time.Time `json:"lastAnswerAt,omitzero"`
}

// Status reports the blocker's state now.
func (b *Blocker) Status() BlockingStatus {
	if b == nil {
		return BlockingStatus{}
	}
	st := BlockingStatus{
		Enabled:      b.turn.Load().hub != nil,
		Standing:     b.standing.Load(),
		Blocked:      b.blocked.Load(),
		Refused:      b.refused.Load(),
		LastErrorAt:  unixTime(b.lastErrorAt.Load()),
		LastAnswerAt: unixTime(b.lastAnswerAt.Load()),
	}
	if msg := b.lastError.Load(); msg != nil {
		st.LastError = *msg
	}
	return st
}

// Status reports the exporter's state now.
func (x *Exporter) Status() Status {
	if x == nil {
		return Status{}
	}
	st := Status{
		QueueSize: cap(x.queue),
		Queued:    len(x.queue),
		Stats: Stats{
			Enqueued: x.enqueued.Load(),
			Shipped:  x.shipped.Load(),
			Dropped:  x.dropped.Load(),
			Rejected: x.rejected.Load(),
			Failures: x.failures.Load(),
		},
		LastErrorAt:   unixTime(x.lastErrorAt.Load()),
		LastShippedAt: unixTime(x.lastShippedAt.Load()),
	}
	if h := x.hub.Load(); h != nil {
		st.Enabled, st.URL, st.Sender = true, h.url, h.sender
	}
	if msg := x.lastError.Load(); msg != nil {
		st.LastError = *msg
	}
	return st
}

func unixTime(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

// current is the gateway's exporter, for the security posture report. One
// per process, as there is one threat pipeline per process.
var current atomic.Pointer[Exporter]

// currentBlocker is the one that goes with it.
var currentBlocker atomic.Pointer[Blocker]

// SetCurrentBlocker registers b as the blocker CurrentStatus reports.
func SetCurrentBlocker(b *Blocker) { currentBlocker.Store(b) }

// SetCurrent registers x as the exporter CurrentStatus reports.
func SetCurrent(x *Exporter) { current.Store(x) }

// CurrentStatus reports the registered exporter, or a disabled status when
// there is none.
func CurrentStatus() Status {
	st := current.Load().Status()
	st.Blocking = currentBlocker.Load().Status()
	return st
}
