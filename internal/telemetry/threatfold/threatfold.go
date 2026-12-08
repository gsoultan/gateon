// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Package threatfold folds a refusal repeated within a window into the threat
// row recorded for its first occurrence (ADR 0114).
//
// A client refused because of an earlier decision -- a shunned address, a
// blocked fingerprint, a reputation score, a rate limit, a geofence -- is
// refused again on every retry, and each retry was a security_threats row of
// about a kilobyte and an audit_logs row besides. A flood from one shunned
// address wrote a row pair per request, so the table grew at the rate of the
// attack it was recording and said nothing new after the first row. A Folder
// lets the first refusal of a kind open a row, and counts the repeats inside
// the window against that row instead of writing their own. Counts are never
// dropped, only folded: the row's hits says how many requests it stands for,
// and every total the dashboard reads sums it.
//
// What folds is the caller's choice; the store folds only refusals that carry
// no evidence (telemetry.AttackEvidenceWeight is zero for every one), so
// nothing the analysis engine or a block decision reads is folded away. Each
// distinct WAF finding keeps its own row.
package threatfold

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// The environment variables that override the tier's settings.
const (
	// EnvWindowSeconds is how long a folded row stays open. 0 turns folding
	// off: every refusal is a row, as before.
	EnvWindowSeconds = "GATEON_THREAT_FOLD_WINDOW_SECONDS"
	// EnvMaxOpen is how many rows may be open at once.
	EnvMaxOpen = "GATEON_THREAT_FOLD_MAX_OPEN"
)

// Limits is how a Folder folds.
type Limits struct {
	// Window is how long a row stays open to repeats after its first
	// occurrence. Zero or less folds nothing.
	Window time.Duration
	// MaxOpen bounds the open rows, and so the memory a Folder holds whatever
	// the traffic: the key is made of request data (address, fingerprint), and
	// a refusal that finds the table full is written as a row of its own.
	MaxOpen int
}

// WithEnv returns l with each environment override that is set and valid. A
// malformed value is ignored, so a typo does not change a bound; the window
// takes 0, which turns folding off, and MaxOpen only a positive number.
func (l Limits) WithEnv() Limits {
	if s, ok := os.LookupEnv(EnvWindowSeconds); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && n >= 0 {
			l.Window = time.Duration(n) * time.Second
		}
	}
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(EnvMaxOpen))); err == nil && n > 0 {
		l.MaxOpen = n
	}
	return l
}

// Key is what makes two refusals the same one. The route and the action are
// in it so a row never stands for a refusal the dashboard would show
// differently; the fingerprint is, so clients behind one address stay apart.
type Key struct {
	Type, SourceIP, Fingerprint, RouteID, Action string
}

// open is one row taking repeats.
type open struct {
	id      string
	until   time.Time
	pending int64
}

// Folder is one store's open rows. It is not safe for concurrent use: the
// telemetry writer, its only user, is one goroutine.
type Folder struct {
	limits Limits
	rows   map[Key]*open
	// closed holds rows replaced with repeats Drain has not handed over yet.
	// At most one entry per open row is added between two Drains.
	closed []open
}

// New returns a Folder held to limits.
func New(limits Limits) *Folder {
	return &Folder{limits: limits, rows: make(map[Key]*open)}
}

// Enabled reports whether the Folder folds anything.
func (f *Folder) Enabled() bool {
	return f != nil && f.limits.Window > 0 && f.limits.MaxOpen > 0
}

// Fold reports whether a refusal of k at now is a repeat of a row still open,
// and if so counts it against that row. When it reports false the caller
// writes the refusal as a row of its own, and passes it to Open.
func (f *Folder) Fold(k Key, now time.Time) bool {
	if !f.Enabled() {
		return false
	}
	r, ok := f.rows[k]
	if !ok || !now.Before(r.until) {
		return false
	}
	r.pending++
	return true
}

// Open makes the row id, written for a refusal of k at now, the one later
// repeats of k fold into until the window ends. It replaces a row of k whose
// window has ended, keeping that row's uncounted repeats for the next Drain.
// With MaxOpen rows open it does nothing, and the next refusal of k is a row
// of its own.
func (f *Folder) Open(k Key, id string, now time.Time) {
	if !f.Enabled() {
		return
	}
	if r, ok := f.rows[k]; ok {
		if r.pending > 0 {
			f.closed = append(f.closed, *r)
		}
		*r = open{id: id, until: now.Add(f.limits.Window)}
		return
	}
	if len(f.rows) >= f.limits.MaxOpen {
		return
	}
	f.rows[k] = &open{id: id, until: now.Add(f.limits.Window)}
}

// Drain hands each row's repeats counted since the last Drain to add, and
// closes the rows whose window ended by now. A row closed with repeats still
// pending hands them over first, so no count is lost to the close.
func (f *Folder) Drain(now time.Time, add func(id string, repeats int64)) {
	if f == nil {
		return
	}
	for _, r := range f.closed {
		add(r.id, r.pending)
	}
	clear(f.closed)
	f.closed = f.closed[:0]
	for k, r := range f.rows {
		if r.pending > 0 {
			add(r.id, r.pending)
			r.pending = 0
		}
		if !now.Before(r.until) {
			delete(f.rows, k)
		}
	}
}

// Len is how many rows are open.
func (f *Folder) Len() int {
	if f == nil {
		return 0
	}
	return len(f.rows)
}
