// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package wardeon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
	wardeonv1 "github.com/gsoultan/gateon/proto/wardeon/v1"
	"github.com/gsoultan/gateon/proto/wardeon/v1/wardeonv1connect"
)

// waitFor bounds every wait in these tests, so a hang fails instead of
// freezing the run.
const waitFor = 5 * time.Second

// push is one Push call as the fake hub saw it.
type push struct {
	auth string
	req  *wardeonv1.PushRequest
}

// fakeHub is a Wardeon IngestService that records what it is sent and
// answers each call with the next error in fail (nil once they run out).
type fakeHub struct {
	wardeonv1connect.UnimplementedIngestServiceHandler
	mu     sync.Mutex
	fail   []error
	pushes chan push
	block  chan struct{} // when non-nil, Push waits on it
}

func (h *fakeHub) Push(ctx context.Context, req *connect.Request[wardeonv1.PushRequest]) (*connect.Response[wardeonv1.PushResponse], error) {
	if h.block != nil {
		select {
		case <-h.block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	h.pushes <- push{auth: req.Header().Get("Authorization"), req: proto.Clone(req.Msg).(*wardeonv1.PushRequest)}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.fail) > 0 {
		err := h.fail[0]
		h.fail = h.fail[1:]
		if err != nil {
			return nil, err
		}
	}
	n := uint32(len(req.Msg.GetEvents())) // #nosec G115 -- a test batch.
	return connect.NewResponse(&wardeonv1.PushResponse{Accepted: n}), nil
}

func startHub(t *testing.T, fail ...error) (*fakeHub, string) {
	t.Helper()
	h := &fakeHub{fail: fail, pushes: make(chan push, 64)}
	path, handler := wardeonv1connect.NewIngestServiceHandler(h)
	mux := http.NewServeMux()
	mux.Handle(path, handler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return h, srv.URL
}

// startExporter runs an exporter sending to url, with timings short enough
// for a test, and stops it at cleanup.
func startExporter(t *testing.T, queue int, cfg *gateonv1.WardeonConfig) *Exporter {
	t.Helper()
	x := New(queue)
	x.flushEvery, x.firstBackoff = 20*time.Millisecond, 5*time.Millisecond
	x.Apply(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { x.Run(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(waitFor + shutdownFlush):
			t.Error("the exporter did not stop")
		}
	})
	return x
}

func next(t *testing.T, h *fakeHub) push {
	t.Helper()
	select {
	case p := <-h.pushes:
		return p
	case <-time.After(waitFor):
		t.Fatal("the hub received no batch")
		return push{}
	}
}

func threat(i int) Event {
	return Event{
		Time:     time.Unix(1_700_000_000, int64(i)),
		Source:   SourceWAF,
		Severity: "high",
		Message:  "sql injection",
		Fields:   []Field{{Name: "source.ip", Value: "198.51.100.7"}},
	}
}

func TestEventsReachTheHubInBatchesWithTheConfiguredSenderAndToken(t *testing.T) {
	h, url := startHub(t)
	x := startExporter(t, 1024, &gateonv1.WardeonConfig{Enabled: true, Url: url, Token: "tok-1", Sender: "gateon@edge-1"})

	for i := range maxBatchEvents + 10 {
		x.Ship(threat(i))
	}
	first, second := next(t, h), next(t, h)

	if got := len(first.req.GetEvents()); got != maxBatchEvents {
		t.Errorf("first batch has %d events, want a full %d", got, maxBatchEvents)
	}
	if got := len(second.req.GetEvents()); got != 10 {
		t.Errorf("second batch has %d events, want the 10 left, sent on the flush timer", got)
	}
	if first.auth != "Bearer tok-1" || first.req.GetSender() != "gateon@edge-1" {
		t.Errorf("auth %q sender %q; want the configured token and sender", first.auth, first.req.GetSender())
	}
	ev := first.req.GetEvents()[0]
	if ev.GetSource() != SourceWAF || ev.GetSeverity() != wardeonv1.Severity_SEVERITY_HIGH ||
		ev.GetTimeUnixNanos() != time.Unix(1_700_000_000, 0).UnixNano() || ev.GetFields()[0].GetName() != "source.ip" {
		t.Errorf("event on the wire = %v", ev)
	}
}

// Ship is called by the threat consumer, which the broadcaster must never
// wait on. With the hub stuck, the queue fills and the rest are dropped and
// counted, and Ship returns at once for every event.
func TestShipNeverBlocksWhenTheHubIsStuck(t *testing.T) {
	h, url := startHub(t)
	h.block = make(chan struct{})
	x := startExporter(t, minQueueSize, &gateonv1.WardeonConfig{Enabled: true, Url: url})
	// Registered after the exporter, so it runs first and the shutdown flush
	// is not left waiting on the stuck hub.
	t.Cleanup(func() { close(h.block) })

	const n = 10_000
	done := make(chan struct{})
	go func() {
		for i := range n {
			x.Ship(threat(i))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(waitFor):
		t.Fatal("Ship blocked behind a stuck hub")
	}
	st := x.Status().Stats
	if st.Enqueued+st.Dropped != n || st.Dropped < n-minQueueSize-maxBatchEvents {
		t.Errorf("stats %+v; want every event either queued or dropped, nearly all dropped", st)
	}
}

func TestARefusedBatchIsSentAgainAsIs(t *testing.T) {
	h, url := startHub(t, connect.NewError(connect.CodeUnavailable, errors.New("hub restarting")))
	x := startExporter(t, 64, &gateonv1.WardeonConfig{Enabled: true, Url: url})

	for i := range 3 {
		x.Ship(threat(i))
	}
	refused, retried := next(t, h), next(t, h)
	if !proto.Equal(refused.req, retried.req) {
		t.Errorf("the retry differs from the refused batch:\n%v\n%v", refused.req, retried.req)
	}
	waitStats(t, x, func(s Stats) bool { return s.Shipped == 3 && s.Failures == 1 && s.Dropped == 0 })
	if x.Status().LastError == "" {
		t.Error("the failed call left no last error for the dashboard")
	}
}

// A batch the hub cannot decode will never be taken; sending it again would
// hold every later event behind it forever.
func TestAMalformedBatchIsCountedAndNotRetried(t *testing.T) {
	h, url := startHub(t, connect.NewError(connect.CodeInvalidArgument, errors.New("bad batch")))
	x := startExporter(t, 64, &gateonv1.WardeonConfig{Enabled: true, Url: url})

	x.Ship(threat(1))
	next(t, h)
	x.Ship(threat(2))
	if got := next(t, h).req.GetEvents()[0].GetTimeUnixNanos(); got != threat(2).Time.UnixNano() {
		t.Fatalf("second call carried event %d; want the new event, not the refused one again", got)
	}
	waitStats(t, x, func(s Stats) bool { return s.Rejected == 1 && s.Shipped == 1 })
}

// A request path is whatever bytes the client sent. Protobuf refuses to
// encode a string that is not UTF-8, so one such threat would fail every
// batch it landed in.
func TestAThreatWithInvalidUTF8StillShips(t *testing.T) {
	h, url := startHub(t)
	x := startExporter(t, 64, &gateonv1.WardeonConfig{Enabled: true, Url: url})

	e := threat(1)
	e.Fields = append(e.Fields, Field{Name: "url.original", Value: "/q?\xff\xfe' OR 1=1"})
	x.Ship(e)
	got := next(t, h).req.GetEvents()[0]
	if got.GetFields()[1].GetValue() != "/q?\uFFFD' OR 1=1" || got.GetLost() != 1 {
		t.Errorf("field %q lost %d; want the bytes replaced and counted", got.GetFields()[1].GetValue(), got.GetLost())
	}
}

// The token goes to the hub that was configured and nowhere else.
func TestARedirectIsNotFollowedWithTheToken(t *testing.T) {
	elsewhere := make(chan string, 1)
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		elsewhere <- r.Header.Get("Authorization")
	}))
	t.Cleanup(other.Close)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirector.Close)

	h := newHub(Settings{URL: redirector.URL, Token: "secret", Sender: "s"})
	t.Cleanup(h.close)
	e := threat(1)
	if err := h.push(t.Context(), []*wardeonv1.Event{e.toProto()}); err == nil {
		t.Fatal("a redirect was taken as success")
	}
	select {
	case got := <-elsewhere:
		t.Fatalf("the redirect target was called, with Authorization %q", got)
	default:
	}
}

func waitStats(t *testing.T, x *Exporter, ok func(Stats) bool) {
	t.Helper()
	deadline := time.Now().Add(waitFor)
	for !ok(x.Status().Stats) {
		if time.Now().After(deadline) {
			t.Fatalf("stats %+v never reached the expected state", x.Status().Stats)
		}
		time.Sleep(time.Millisecond) // polling a counter, not timing a result
	}
}

// Every setting changes what the exporter does, on save: the URL where
// events go, the token and sender they carry, and enabled whether they are
// queued at all.
func TestApplyChangesWhereEventsGoAndWhetherTheyAreQueued(t *testing.T) {
	a, urlA := startHub(t)
	b, urlB := startHub(t)
	x := startExporter(t, 64, &gateonv1.WardeonConfig{Enabled: true, Url: urlA, Token: "ta", Sender: "one"})

	x.Ship(threat(1))
	if p := next(t, a); p.auth != "Bearer ta" || p.req.GetSender() != "one" {
		t.Fatalf("hub A got auth %q sender %q", p.auth, p.req.GetSender())
	}

	x.Apply(&gateonv1.WardeonConfig{Enabled: true, Url: urlB, Token: "tb", Sender: "two"})
	x.Ship(threat(2))
	if p := next(t, b); p.auth != "Bearer tb" || p.req.GetSender() != "two" {
		t.Fatalf("hub B got auth %q sender %q", p.auth, p.req.GetSender())
	}
	select {
	case p := <-a.pushes:
		t.Fatalf("hub A still received a batch after the URL changed: %v", p.req)
	default:
	}

	x.Apply(&gateonv1.WardeonConfig{Enabled: false, Url: urlB, Token: "tb"})
	before := x.Status().Stats.Enqueued
	x.Ship(threat(3))
	if st := x.Status(); st.Enabled || st.Stats.Enqueued != before {
		t.Errorf("export off, yet status %+v queued the event", st)
	}
}
