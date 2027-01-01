// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"github.com/gsoultan/gateon/internal/config"
	"github.com/gsoultan/gateon/internal/telemetry"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
	wardeonv1 "github.com/gsoultan/gateon/proto/wardeon/v1"
	"github.com/gsoultan/gateon/proto/wardeon/v1/wardeonv1connect"
)

type recordingHub struct {
	wardeonv1connect.UnimplementedIngestServiceHandler
	got chan *wardeonv1.PushRequest
}

func (h *recordingHub) Push(_ context.Context, req *connect.Request[wardeonv1.PushRequest]) (*connect.Response[wardeonv1.PushResponse], error) {
	h.got <- proto.Clone(req.Msg).(*wardeonv1.PushRequest)
	return connect.NewResponse(&wardeonv1.PushResponse{}), nil
}

// TestTheWardeonSettingDecidesWhetherThreatsReachTheHub drives the setting
// the way every transport does -- REST, Connect and gRPC all end in the
// registry's Update -- and watches a recorded threat reach the hub, or not.
// It is the dashboard's "Send events to Wardeon" switch, proven to change
// what the gateway does without a restart.
func TestTheWardeonSettingDecidesWhetherThreatsReachTheHub(t *testing.T) {
	hub := &recordingHub{got: make(chan *wardeonv1.PushRequest, 8)}
	path, handler := wardeonv1connect.NewIngestServiceHandler(hub)
	mux := http.NewServeMux()
	mux.Handle(path, handler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	reg := config.NewGlobalRegistry(filepath.Join(t.TempDir(), "global.json"))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	exporter := initWardeonExporter(ctx, reg)
	sinks := threatSinks{hub: exporter}
	attack := &telemetry.SecurityThreat{
		Type: "sqli", SourceIP: "198.51.100.7", RequestURI: "/search?q=' OR 1=1--",
		Method: "GET", Severity: "high", Details: "SQL injection in q", Time: time.Unix(1_800_000_000, 0),
	}
	save := func(w *gateonv1.WardeonConfig) {
		t.Helper()
		next := proto.Clone(reg.Get(ctx)).(*gateonv1.GlobalConfig)
		next.Wardeon = w
		if err := reg.Update(ctx, next); err != nil {
			t.Fatalf("save: %v", err)
		}
	}

	sinks.forward(attack)
	if n := exporter.Status().Stats.Enqueued; n != 0 {
		t.Fatalf("export is off by default, yet %d events were queued", n)
	}

	save(&gateonv1.WardeonConfig{Enabled: true, Url: srv.URL, Sender: "gateon@test"})
	sinks.forward(attack)
	var req *wardeonv1.PushRequest
	select {
	case req = <-hub.got:
	case <-time.After(10 * time.Second):
		t.Fatal("export was turned on and the hub received nothing")
	}
	ev := req.GetEvents()[0]
	fields := map[string]string{}
	for _, f := range ev.GetFields() {
		fields[f.GetName()] = f.GetValue()
	}
	if req.GetSender() != "gateon@test" || ev.GetSource() != "gateon.waf" ||
		ev.GetSeverity() != wardeonv1.Severity_SEVERITY_HIGH || ev.GetMessage() != "SQL injection in q" ||
		fields["source.ip"] != "198.51.100.7" || fields["url.original"] != attack.RequestURI ||
		fields["rule.name"] != "sqli" || fields["http.request.method"] != "GET" {
		t.Errorf("the hub received sender %q event %v", req.GetSender(), ev)
	}

	save(&gateonv1.WardeonConfig{Enabled: false, Url: srv.URL})
	before := exporter.Status().Stats.Enqueued
	sinks.forward(attack)
	if after := exporter.Status().Stats.Enqueued; after != before {
		t.Errorf("export was turned off and the threat was still queued (%d -> %d)", before, after)
	}
}
