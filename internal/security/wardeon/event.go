// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Package wardeon sends Gateon's security events to a Wardeon hub over its
// IngestService (ADR 0116). It is a sink beside internal/security/siem: the
// same recorded threats and correlated incidents, in the hub's own binary
// protobuf wire format, in batches.
//
// Nothing here runs on the request path. Ship is a non-blocking send into a
// bounded queue; one worker goroutine builds batches and delivers them, and
// when the hub is slow or down the queue fills and further events are dropped
// and counted rather than held.
package wardeon

import (
	"strings"
	"time"
	"unicode/utf8"

	wardeonv1 "github.com/gsoultan/gateon/proto/wardeon/v1"
)

// Sources name what in the gateway wrote an event, as the hub's Event.source.
const (
	// SourceWAF is a single recorded threat: a WAF match, a rate-limit or
	// reputation refusal, a honeypot hit and the like.
	SourceWAF = "gateon.waf"
	// SourceCorrelation is an incident the correlation engine built from
	// several threats.
	SourceCorrelation = "gateon.correlation"
)

// Per-event ceilings. Everything in an event comes from a request an
// attacker wrote, so each part is cut to these before it is queued, and the
// parts cut are counted in the event's lost field for the hub to see.
const (
	maxMessageBytes = 2048
	maxValueBytes   = 1024
	maxNameBytes    = 64
	maxFields       = 32
)

// Field is one named value of an event. Names follow the Elastic Common
// Schema where one fits, such as "source.ip" or "url.original".
type Field struct {
	Name  string
	Value string
}

// Event is one security event waiting for the hub.
type Event struct {
	Time     time.Time
	Source   string
	Severity string // gateon's word: info, low, medium, high, critical
	Message  string
	Fields   []Field
	// Lost counts the parts cut to fit the ceilings above.
	Lost uint32
}

// bound cuts e to the per-event ceilings and makes every string valid UTF-8,
// counting what it changed in e.Lost. Protobuf refuses to encode a string
// that is not UTF-8, and a request path, a header or a payload carries
// whatever bytes the client chose: without this one hostile request would
// make every batch it lands in fail to encode, forever.
func (e *Event) bound() {
	e.Message = e.clip(e.Message, maxMessageBytes)
	e.Source = e.clip(e.Source, maxNameBytes)
	e.Severity = e.clip(e.Severity, maxNameBytes)
	if len(e.Fields) > maxFields {
		e.Lost += uint32(len(e.Fields) - maxFields) // #nosec G115 -- bounded by the slice length.
		e.Fields = e.Fields[:maxFields]
	}
	for i := range e.Fields {
		e.Fields[i].Name = e.clip(e.Fields[i].Name, maxNameBytes)
		e.Fields[i].Value = e.clip(e.Fields[i].Value, maxValueBytes)
	}
}

// clip returns s as valid UTF-8 of at most limit bytes, cut on a rune
// boundary, and counts a change in e.Lost. The result is a copy when it was
// cut, so a short field does not keep a large request string alive in the
// queue.
func (e *Event) clip(s string, limit int) string {
	changed := false
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
		changed = true
	}
	if len(s) > limit {
		cut := limit
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = strings.Clone(s[:cut])
		changed = true
	}
	if changed {
		e.Lost++
	}
	return s
}

// severityOf maps gateon's severity words onto the hub's enum. "warning" is
// what a few detectors say for medium.
func severityOf(s string) wardeonv1.Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "info", "informational":
		return wardeonv1.Severity_SEVERITY_INFO
	case "low":
		return wardeonv1.Severity_SEVERITY_LOW
	case "medium", "warning":
		return wardeonv1.Severity_SEVERITY_MEDIUM
	case "high":
		return wardeonv1.Severity_SEVERITY_HIGH
	case "critical":
		return wardeonv1.Severity_SEVERITY_CRITICAL
	default:
		return wardeonv1.Severity_SEVERITY_UNSPECIFIED
	}
}

// toProto renders a bounded event in the hub's wire format.
func (e *Event) toProto() *wardeonv1.Event {
	fields := make([]*wardeonv1.Field, 0, len(e.Fields))
	for _, f := range e.Fields {
		fields = append(fields, &wardeonv1.Field{Name: f.Name, Value: f.Value})
	}
	return &wardeonv1.Event{
		TimeUnixNanos: e.Time.UnixNano(),
		Source:        e.Source,
		Severity:      severityOf(e.Severity),
		Message:       e.Message,
		Fields:        fields,
		Lost:          e.Lost,
	}
}
