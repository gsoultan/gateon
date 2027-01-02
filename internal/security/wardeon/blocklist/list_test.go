// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package blocklist

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"github.com/gsoultan/gateon/internal/config"
	"github.com/gsoultan/gateon/internal/db"
	"github.com/gsoultan/gateon/internal/middleware/security/identity"
	"github.com/gsoultan/gateon/internal/telemetry"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
	wardeonv1 "github.com/gsoultan/gateon/proto/wardeon/v1"
	"github.com/gsoultan/gateon/proto/wardeon/v1/wardeonv1connect"
)

// askingHub is a Wardeon hub at which somebody asks for blocks.
type askingHub struct {
	wardeonv1connect.UnimplementedResponseServiceHandler
	calls   chan *wardeonv1.TakeActionsRequest
	answers chan *wardeonv1.TakeActionsResponse
}

func (h *askingHub) TakeActions(ctx context.Context, req *connect.Request[wardeonv1.TakeActionsRequest]) (*connect.Response[wardeonv1.TakeActionsResponse], error) {
	h.calls <- proto.Clone(req.Msg).(*wardeonv1.TakeActionsRequest)
	select {
	case a := <-h.answers:
		return connect.NewResponse(a), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (h *askingHub) call(t *testing.T) *wardeonv1.TakeActionsRequest {
	t.Helper()
	select {
	case req := <-h.calls:
		return req
	case <-time.After(15 * time.Second):
		t.Fatal("the gateway does not ask the hub")
		return nil
	}
}

type services []*gateonv1.Service

func (s services) List(context.Context) []*gateonv1.Service { return s }

// TestTheWardeonSettingDecidesWhetherTheHubBlocks saves the setting the way
// every transport does and asks the request path's own predicate whether a
// client is refused: the dashboard's "Let the hub block addresses", proven to
// change what the gateway does, without a restart.
func TestTheWardeonSettingDecidesWhetherTheHubBlocks(t *testing.T) {
	t.Setenv("GATEON_TRACE_DIR", t.TempDir())
	path := filepath.Join(t.TempDir(), "gateon.db")
	conn, dialect, err := db.Open("sqlite://" + path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(conn, dialect); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	_ = telemetry.ClosePathStatsStore(t.Context())
	if err := telemetry.InitPathStatsStore("sqlite://"+path, 1); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = telemetry.ClosePathStatsStore(context.Background()) })

	hub := &askingHub{calls: make(chan *wardeonv1.TakeActionsRequest, 8), answers: make(chan *wardeonv1.TakeActionsResponse, 1)}
	mux := http.NewServeMux()
	mux.Handle(wardeonv1connect.NewResponseServiceHandler(hub))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	reg := config.NewGlobalRegistry(filepath.Join(t.TempDir(), "global.json"))
	backends := services{{Name: "shop", WeightedTargets: []*gateonv1.Target{{Url: "http://192.0.2.10:8080"}}}}
	blocker := Start(ctx, reg, backends)
	save := func(may bool) {
		t.Helper()
		next := proto.Clone(reg.Get(ctx)).(*gateonv1.GlobalConfig)
		next.Wardeon = &gateonv1.WardeonConfig{Enabled: true, Url: srv.URL, Token: "key", Sender: "gateon@test", MayBlock: may}
		if err := reg.Update(ctx, next); err != nil {
			t.Fatalf("save: %v", err)
		}
	}

	save(false)
	if blocker.Status().Enabled {
		t.Fatal("the hub may block though nobody said so")
	}
	save(true)
	hub.call(t)

	const attacker, backend = "203.0.113.70", "192.0.2.10"
	block := func(id uint64, ip string) *wardeonv1.HostAction {
		return &wardeonv1.HostAction{Id: id, Kind: wardeonv1.ActionKind_ACTION_KIND_BLOCK_ADDRESS, Target: ip, Seconds: 600}
	}
	hub.answers <- &wardeonv1.TakeActionsResponse{Begin: []*wardeonv1.HostAction{block(1, attacker), block(2, backend)}}
	told := hub.call(t)
	if !identity.AddressBlocked(attacker) {
		t.Error("the hub had the address blocked, and its requests are served")
	}
	if identity.AddressBlocked(backend) {
		t.Error("the hub had a backend blocked")
	}
	o := told.GetOutcomes()
	if len(o) != 2 || o[0].GetProblem() != "" || !strings.Contains(o[1].GetProblem(), "of the service shop") {
		t.Errorf("the hub is told %v", o)
	}
	if s := told.GetStanding(); len(s) != 1 || s[0].GetId() != 1 {
		t.Errorf("standing = %v", s)
	}

	hub.answers <- &wardeonv1.TakeActionsResponse{End: []uint64{1}}
	hub.call(t)
	if identity.AddressBlocked(attacker) {
		t.Error("the hub lifted the block, and the address is still refused")
	}
	save(false)
	if blocker.Status().Enabled {
		t.Error("it was turned off and is in force")
	}
}
