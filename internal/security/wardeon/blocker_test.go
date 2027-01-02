// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package wardeon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
	wardeonv1 "github.com/gsoultan/gateon/proto/wardeon/v1"
	"github.com/gsoultan/gateon/proto/wardeon/v1/wardeonv1connect"
)

const blockKind = wardeonv1.ActionKind_ACTION_KIND_BLOCK_ADDRESS

// actionHub is a Wardeon ResponseService: it holds a call until the test gives
// an answer, as the hub does until somebody asks for something.
type actionHub struct {
	wardeonv1connect.UnimplementedResponseServiceHandler
	calls   chan *wardeonv1.TakeActionsRequest
	answers chan hubAnswer
	gone    chan struct{} // told when a caller hangs up
}

type hubAnswer struct {
	res *wardeonv1.TakeActionsResponse
	err error
}

func (h *actionHub) TakeActions(ctx context.Context, req *connect.Request[wardeonv1.TakeActionsRequest]) (*connect.Response[wardeonv1.TakeActionsResponse], error) {
	if req.Header().Get("Authorization") != "Bearer key" {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("who is that"))
	}
	h.calls <- proto.Clone(req.Msg).(*wardeonv1.TakeActionsRequest)
	select {
	case a := <-h.answers:
		if a.err != nil {
			return nil, a.err
		}
		return connect.NewResponse(a.res), nil
	case <-ctx.Done():
		h.gone <- struct{}{}
		return nil, ctx.Err()
	}
}

func startActionHub(t *testing.T) (*actionHub, string) {
	t.Helper()
	h := &actionHub{
		calls: make(chan *wardeonv1.TakeActionsRequest, 16), answers: make(chan hubAnswer), gone: make(chan struct{}, 16),
	}
	mux := http.NewServeMux()
	mux.Handle(wardeonv1connect.NewResponseServiceHandler(h))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return h, srv.URL
}

func (h *actionHub) call(t *testing.T) *wardeonv1.TakeActionsRequest {
	t.Helper()
	select {
	case req := <-h.calls:
		return req
	case <-time.After(waitFor):
		t.Fatal("the gateway does not ask the hub")
		return nil
	}
}

func (h *actionHub) answer(t *testing.T, a hubAnswer) {
	t.Helper()
	select {
	case h.answers <- a:
	case <-time.After(waitFor):
		t.Fatal("no call waits at the hub")
	}
}

// fakeList is a block list in memory.
type fakeList struct {
	mu        sync.Mutex
	blocks    []Block
	protected string
	err       error
}

func (l *fakeList) Standing(context.Context) ([]Block, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	over := func(b Block) bool { return !b.Until.After(time.Now()) }
	l.blocks = slices.DeleteFunc(l.blocks, over)
	return slices.Clone(l.blocks), nil
}

func (l *fakeList) Block(_ context.Context, id uint64, ip string, d time.Duration) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return l.err
	}
	l.blocks = append(l.blocks, Block{ID: id, IP: ip, Until: time.Now().Add(d)})
	return nil
}

func (l *fakeList) Release(_ context.Context, b Block) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.blocks = slices.DeleteFunc(l.blocks, func(x Block) bool { return x.ID == b.ID })
	return nil
}

func (l *fakeList) Protected(_ context.Context, ip netip.Addr) string {
	if ip.String() == l.protected {
		return "it is ours"
	}
	return ""
}

func (l *fakeList) addresses() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var all []string
	for _, b := range l.blocks {
		all = append(all, b.IP)
	}
	return all
}

func mayBlock(url string) *gateonv1.WardeonConfig {
	return &gateonv1.WardeonConfig{Enabled: true, Url: url, Token: "key", Sender: "gateon@edge-1", MayBlock: true}
}

func startBlocker(t *testing.T, list BlockList, c *gateonv1.WardeonConfig) *Blocker {
	t.Helper()
	b := NewBlocker(list)
	b.firstWait, b.pause = 5*time.Millisecond, time.Millisecond
	runBlocker(t, b, c)
	return b
}

func runBlocker(t *testing.T, b *Blocker, c *gateonv1.WardeonConfig) {
	t.Helper()
	b.Apply(c)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { b.Run(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(waitFor):
			t.Error("the blocker did not stop")
		}
	})
}

func begin(all ...*wardeonv1.HostAction) hubAnswer {
	return hubAnswer{res: &wardeonv1.TakeActionsResponse{Begin: all}}
}

func TestTheHubBlocksAndUnblocks(t *testing.T) {
	hub, url := startActionHub(t)
	list := &fakeList{}
	b := startBlocker(t, list, mayBlock(url))

	first := hub.call(t)
	if first.GetSender() != "gateon@edge-1" || !slices.Equal(first.GetAble(), []wardeonv1.ActionKind{blockKind}) || len(first.GetStanding()) != 0 {
		t.Fatalf("the gateway says %v; want its name, that it can block, and nothing that stands", first)
	}
	hub.answer(t, begin(&wardeonv1.HostAction{Id: 7, Kind: blockKind, Target: "203.0.113.7", Seconds: 600}))
	told := hub.call(t)
	if got := list.addresses(); !slices.Equal(got, []string{"203.0.113.7"}) {
		t.Fatalf("blocked = %v", got)
	}
	if o := told.GetOutcomes(); len(o) != 1 || o[0].GetId() != 7 || o[0].GetProblem() != "" {
		t.Errorf("outcomes = %v", o)
	}
	if s := told.GetStanding(); len(s) != 1 || s[0].GetId() != 7 || s[0].GetSeconds() < 590 || s[0].GetSeconds() > 600 {
		t.Errorf("standing = %v", s)
	}

	// The hub did not hear of it and asks again: nothing is done twice.
	hub.answer(t, begin(&wardeonv1.HostAction{Id: 7, Kind: blockKind, Target: "203.0.113.7", Seconds: 600}))
	if o := hub.call(t).GetOutcomes(); len(o) != 1 || o[0].GetProblem() != "" || len(list.addresses()) != 1 {
		t.Errorf("asked again: outcomes %v, blocked %v", o, list.addresses())
	}

	hub.answer(t, hubAnswer{res: &wardeonv1.TakeActionsResponse{End: []uint64{7, 99}}})
	if s := hub.call(t).GetStanding(); len(s) != 0 || len(list.addresses()) != 0 {
		t.Errorf("after the hub ended it: standing %v, blocked %v", s, list.addresses())
	}
	if st := b.Status(); !st.Enabled || st.Blocked != 1 || st.Refused != 0 || st.LastError != "" || st.LastAnswerAt.IsZero() {
		t.Errorf("status = %+v", st)
	}
}

func TestWhatIsNotBlockedIsSaidWithAReason(t *testing.T) {
	hub, url := startActionHub(t)
	list := &fakeList{protected: "192.0.2.1"}
	b := startBlocker(t, list, mayBlock(url))
	hub.call(t)
	cases := []struct {
		act  *wardeonv1.HostAction
		want string
	}{
		{&wardeonv1.HostAction{Kind: wardeonv1.ActionKind_ACTION_KIND_ISOLATE_HOST, Seconds: 60}, "nothing else"},
		{&wardeonv1.HostAction{Kind: wardeonv1.ActionKind_ACTION_KIND_LOCK_ACCOUNT, Target: "admin", Seconds: 60}, "nothing else"},
		{&wardeonv1.HostAction{Kind: blockKind, Target: "0.0.0.0/0", Seconds: 60}, "no address"},
		{&wardeonv1.HostAction{Kind: blockKind, Target: "fe80::1%eth0", Seconds: 60}, "no address"},
		{&wardeonv1.HostAction{Kind: blockKind, Target: "", Seconds: 60}, "no address"},
		{&wardeonv1.HostAction{Kind: blockKind, Target: "203.0.113.7"}, "31 days"},
		{&wardeonv1.HostAction{Kind: blockKind, Target: "203.0.113.7", Seconds: 1 << 63}, "31 days"},
		{&wardeonv1.HostAction{Kind: blockKind, Target: "192.0.2.1", Seconds: 60}, "it is ours"},
		// The same address as a program that speaks IPv6 writes it.
		{&wardeonv1.HostAction{Kind: blockKind, Target: "::ffff:192.0.2.1", Seconds: 60}, "it is ours"},
	}
	for i, c := range cases {
		c.act.Id = uint64(i + 1) // #nosec G115 -- a handful.
		hub.answer(t, begin(c.act))
		if o := hub.call(t).GetOutcomes(); len(o) != 1 || o[0].GetId() != c.act.GetId() || !strings.Contains(o[0].GetProblem(), c.want) {
			t.Errorf("%v: outcomes %v, want a problem with %q", c.act, o, c.want)
		}
	}
	list.mu.Lock()
	list.err = errors.New("held for longer")
	list.mu.Unlock()
	hub.answer(t, begin(&wardeonv1.HostAction{Id: 50, Kind: blockKind, Target: "203.0.113.7", Seconds: 60}))
	if o := hub.call(t).GetOutcomes(); len(o) != 1 || o[0].GetProblem() != "held for longer" {
		t.Errorf("outcomes = %v", o)
	}
	if got := list.addresses(); len(got) != 0 {
		t.Errorf("blocked = %v", got)
	}
	if st := b.Status(); st.Refused != int64(len(cases)+1) || st.Blocked != 0 {
		t.Errorf("status = %+v", st)
	}
}

// A hub that was taken over cannot fill the block list, or have one answer
// keep the gateway busy.
func TestTheHubBlocksNoMoreThanItMay(t *testing.T) {
	hub, url := startActionHub(t)
	list := &fakeList{}
	for i := range MaxHubBlocks - 1 {
		list.blocks = append(list.blocks, Block{ID: uint64(i + 1000), IP: "198.51.100.1", Until: time.Now().Add(time.Hour)}) // #nosec G115
	}
	startBlocker(t, list, mayBlock(url))
	hub.call(t)
	var many []*wardeonv1.HostAction
	for i := range maxPerAnswer + 10 {
		many = append(many, &wardeonv1.HostAction{Id: uint64(i + 1), Kind: blockKind, Target: "203.0.113.7", Seconds: 60}) // #nosec G115
	}
	hub.answer(t, begin(many...))
	o := hub.call(t).GetOutcomes()
	if len(o) != maxPerAnswer || o[0].GetProblem() != "" || !strings.Contains(o[1].GetProblem(), "no more") {
		t.Errorf("%d outcomes, %v then %v", len(o), o[0], o[1])
	}
	if n := len(list.addresses()); n != MaxHubBlocks {
		t.Errorf("%d are blocked, want %d", n, MaxHubBlocks)
	}
}

// The hub hears that a block is over when it is, not when it next has
// something to say.
func TestTheHubHearsThatABlockIsOver(t *testing.T) {
	hub, url := startActionHub(t)
	list := &fakeList{blocks: []Block{{ID: 4, IP: "203.0.113.4", Until: time.Now().Add(200 * time.Millisecond)}}}
	b := startBlocker(t, list, mayBlock(url))
	if s := hub.call(t).GetStanding(); len(s) != 1 {
		t.Fatalf("standing = %v", s)
	}
	if s := hub.call(t).GetStanding(); len(s) != 0 {
		t.Errorf("standing = %v after it was over", s)
	}
	if st := b.Status(); st.LastError != "" {
		t.Errorf("that is no failure: %+v", st)
	}
}

// What came of an action is told again until the hub has heard it.
func TestAnOutcomeIsToldUntilItIsHeard(t *testing.T) {
	hub, url := startActionHub(t)
	b := startBlocker(t, &fakeList{}, mayBlock(url))
	hub.call(t)
	hub.answer(t, begin(&wardeonv1.HostAction{Id: 7, Kind: blockKind, Target: "nobody", Seconds: 60}))
	for range 2 {
		if o := hub.call(t).GetOutcomes(); len(o) != 1 || o[0].GetId() != 7 {
			t.Fatalf("outcomes = %v", o)
		}
		hub.answer(t, hubAnswer{err: connect.NewError(connect.CodeUnavailable, errors.New("10.0.0.9 is restarting"))})
	}
	hub.call(t)
	hub.answer(t, hubAnswer{res: &wardeonv1.TakeActionsResponse{}})
	if o := hub.call(t).GetOutcomes(); len(o) != 0 {
		t.Errorf("outcomes = %v after the hub heard them", o)
	}
	st := b.Status()
	if !strings.Contains(st.LastError, "could not be reached") || strings.Contains(st.LastError, "10.0.0.9") {
		t.Errorf("the dashboard is told %q", st.LastError)
	}
}

// A hub that is back and has nothing to ask for is not shown as failing until
// it answers, which may take it minutes.
func TestAHubThatKeepsTheCallIsThere(t *testing.T) {
	hub, url := startActionHub(t)
	b := NewBlocker(&fakeList{})
	b.firstWait, b.pause, b.held = time.Millisecond, time.Millisecond, 20*time.Millisecond
	runBlocker(t, b, mayBlock(url))
	hub.call(t)
	hub.answer(t, hubAnswer{err: connect.NewError(connect.CodeUnavailable, errors.New("restarting"))})
	hub.call(t)
	for began := time.Now(); !b.Status().LastAnswerAt.After(b.Status().LastErrorAt); time.Sleep(time.Millisecond) {
		if time.Since(began) > waitFor {
			t.Fatalf("it still fails: %+v", b.Status())
		}
	}
}

func TestNobodyIsAskedUnlessTheSettingSaysSo(t *testing.T) {
	hub, url := startActionHub(t)
	off, noKey, noExport := mayBlock(url), mayBlock(url), mayBlock(url)
	off.MayBlock, noKey.Token, noExport.Enabled = false, "", false
	for _, c := range []*gateonv1.WardeonConfig{nil, off, noKey, noExport} {
		b := NewBlocker(&fakeList{})
		b.Apply(c)
		if b.Status().Enabled {
			t.Errorf("%v lets the hub block", c)
		}
	}

	b := startBlocker(t, &fakeList{}, off)
	select {
	case <-hub.calls:
		t.Fatal("the hub is asked though it may not block")
	case <-time.After(50 * time.Millisecond):
	}
	b.Apply(mayBlock(url))
	hub.call(t)
	// The call that waits ends with the permission, so nothing the hub asks
	// for after that is done.
	b.Apply(off)
	select {
	case <-hub.gone:
	case <-time.After(waitFor):
		t.Fatal("the call still waits at the hub after it was turned off")
	}
	select {
	case <-hub.calls:
		t.Fatal("the hub is asked after it was turned off")
	case <-time.After(50 * time.Millisecond):
	}
	if b.Status().Enabled {
		t.Error("the status says that it may block")
	}
}

func TestAHubThatRefusesIsNotAskedAtOnceAgain(t *testing.T) {
	for _, code := range []connect.Code{connect.CodeUnauthenticated, connect.CodeAlreadyExists, connect.CodeUnimplemented} {
		if !lasts(connect.NewError(code, nil)) {
			t.Errorf("%v passes by itself", code)
		}
	}
	if lasts(connect.NewError(connect.CodeUnavailable, nil)) {
		t.Error("a hub that is away is not asked for a minute")
	}
}
