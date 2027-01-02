// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package wardeon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"

	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
	wardeonv1 "github.com/gsoultan/gateon/proto/wardeon/v1"
)

// The hub answers TakeActions as soon as there is something to do, and with
// nothing within five minutes. The gateway then calls again at once.
const (
	takeTimeout = 330 * time.Second
	// MaxHubBlocks is the most addresses the hub may have blocked here at a
	// time; it is refused more. As many as its agents hold.
	MaxHubBlocks = 2000
	// MaxHubBlock is the longest block it may ask for, as on a host.
	MaxHubBlock = 31 * 24 * time.Hour
	// maxPerAnswer bounds the work of one answer. The hub gives what was left
	// over again.
	maxPerAnswer = 64
	// actTimeout bounds one of them: the look at whom the gateway depends on,
	// and the write.
	actTimeout = 10 * time.Second
	// takenWait is the pause when another gateway calls with this name, or
	// the hub is too old to ask. Neither changes by asking again at once.
	takenWait = time.Minute
	// briefly is the least between two calls, so a hub that answers at once
	// with nothing, again and again, costs next to nothing.
	briefly = time.Second
	// heldFor is how long a call waits before it counts as an answer: longer
	// than it takes to find that the hub cannot be reached, and far shorter
	// than the hub keeps it. Else the dashboard would call a hub that is back
	// failing for minutes.
	heldFor = dialTimeout + tlsHandshakeTimeout + 2*time.Second
)

// Block is an address the hub had blocked here, and that is blocked still.
type Block struct {
	ID    uint64 // the hub's action
	IP    string
	Until time.Time
}

// BlockList is the gateway's block list as the hub may use it.
type BlockList interface {
	// Standing lists what the hub had blocked and still is, at most
	// MaxHubBlocks. What an operator lifted or replaced is not in it.
	Standing(ctx context.Context) ([]Block, error)
	// Block refuses ip everywhere for d. An error's text is shown to whoever
	// asked for it in the hub.
	Block(ctx context.Context, id uint64, ip string, d time.Duration) error
	// Release ends b, and nothing that took its place.
	Release(ctx context.Context, b Block) error
	// Protected says why ip must not be blocked, or nothing.
	Protected(ctx context.Context, ip netip.Addr) string
}

// Blocker asks the configured hub which addresses to block at the gateway, and
// tells it which are (ADR 0117). To the hub it is a host's agent that can do
// that and nothing else. Safe for concurrent use; Run on one goroutine.
type Blocker struct {
	list    BlockList
	applyMu sync.Mutex
	turn    atomic.Pointer[turn]
	// firstWait is minBackoff and pause is briefly; fields so a test need not
	// wait seconds.
	firstWait, pause, held time.Duration

	blocked, refused, standing atomic.Int64
	lastError                  atomic.Pointer[string]
	lastErrorAt, lastAnswerAt  atomic.Int64
}

// turn is one configured hub, or none, for as long as that is what is
// configured: ended is closed when something else is.
type turn struct {
	hub   *hub
	ended chan struct{}
}

// NewBlocker returns one for list. It calls nobody until Apply gives it a hub
// that may block.
func NewBlocker(list BlockList) *Blocker {
	b := &Blocker{list: list, firstWait: minBackoff, pause: briefly, held: heldFor}
	b.turn.Store(&turn{ended: make(chan struct{})})
	return b
}

// Apply puts c in force. What the hub had blocked before it may no longer
// block stays until its time is over, or somebody here lifts it.
func (b *Blocker) Apply(c *gateonv1.WardeonConfig) {
	b.applyMu.Lock()
	defer b.applyMu.Unlock()
	s, on := SettingsFrom(c)
	on = on && c.GetMayBlock() && s.Token != ""
	old := b.turn.Load()
	if on && old.hub.same(s) || !on && old.hub == nil {
		return
	}
	next := &turn{ended: make(chan struct{})}
	if on {
		next.hub = newHub(s)
	}
	b.turn.Store(next)
	close(old.ended)
	old.hub.close()
}

// Run does what the hub asks for until ctx ends.
func (b *Blocker) Run(ctx context.Context) {
	for ctx.Err() == nil {
		t := b.turn.Load()
		if t.hub == nil {
			select {
			case <-ctx.Done():
			case <-t.ended:
			}
			continue
		}
		b.serve(ctx, t)
	}
}

// serve does what t's hub asks for, until ctx or t ends.
func (b *Blocker) serve(ctx context.Context, t *turn) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-t.ended:
			cancel()
		case <-ctx.Done():
		}
	}()
	var outcomes []*wardeonv1.ActionOutcome // what the hub may not have heard of
	wait := b.firstWait
	for ctx.Err() == nil {
		began := time.Now()
		answer, standing, err := b.ask(ctx, t.hub, outcomes)
		pause := b.pause
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			b.note(err)
			// A proxy that gives up on a call that waits is no hub that is
			// away.
			if time.Since(began) >= maxBackoff {
				wait = b.firstWait
			}
			pause, wait = wait, min(wait*2, maxBackoff)
			if lasts(err) {
				pause = takenWait
			}
		case answer == nil:
			// One of the blocks is over, and the hub is told so.
		default:
			wait = b.firstWait
			outcomes = b.act(ctx, answer, standing)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}

// ask tells h what stands and what came of what it asked for, and waits for
// what it wants next. The answer is nil when one of the blocks ended first.
func (b *Blocker) ask(ctx context.Context, h *hub, outcomes []*wardeonv1.ActionOutcome) (*wardeonv1.TakeActionsResponse, []Block, error) {
	looked, done := context.WithTimeout(ctx, actTimeout)
	standing, err := b.list.Standing(looked)
	done()
	if err != nil {
		return nil, nil, errNoBlockList
	}
	b.standing.Store(int64(len(standing)))
	now := time.Now()
	req := &wardeonv1.TakeActionsRequest{
		Sender:   h.sender,
		Able:     []wardeonv1.ActionKind{wardeonv1.ActionKind_ACTION_KIND_BLOCK_ADDRESS},
		Outcomes: outcomes,
	}
	wake := now.Add(takeTimeout)
	ends := false
	for _, s := range standing {
		left := max(0, s.Until.Sub(now))
		req.Standing = append(req.Standing, &wardeonv1.StandingAction{Id: s.ID, Seconds: uint64(left / time.Second)})
		if end := s.Until.Add(time.Second); end.Before(wake) {
			wake, ends = end, true
		}
	}
	call, cancel := context.WithDeadline(ctx, wake)
	defer cancel()
	held := time.AfterFunc(b.held, func() { b.lastAnswerAt.Store(time.Now().UnixNano()) })
	answer, err := h.take(call, req)
	held.Stop()
	if err != nil {
		// The hub is told the deadline and may say first that it has passed.
		if ends && (call.Err() != nil || connect.CodeOf(err) == connect.CodeDeadlineExceeded) {
			return nil, standing, nil
		}
		return nil, standing, err
	}
	b.lastAnswerAt.Store(time.Now().UnixNano())
	return answer, standing, nil
}

// act does what the hub asked for and says what came of it.
func (b *Blocker) act(ctx context.Context, answer *wardeonv1.TakeActionsResponse, standing []Block) []*wardeonv1.ActionOutcome {
	for _, id := range firstOf(answer.GetEnd()) {
		for _, s := range standing {
			if s.ID != id {
				continue
			}
			one, done := context.WithTimeout(ctx, actTimeout)
			if err := b.list.Release(one, s); err != nil {
				b.note(errNoBlockList)
			}
			done()
		}
	}
	var outcomes []*wardeonv1.ActionOutcome
	n := len(standing)
	for _, a := range firstOf(answer.GetBegin()) {
		stands := slices.ContainsFunc(standing, func(s Block) bool { return s.ID == a.GetId() })
		problem := ""
		switch {
		case stands: // It was done, and the hub had not heard of it.
		case n >= MaxHubBlocks:
			problem = fmt.Sprintf("this gateway already blocks %d addresses for the hub, and no more at a time", MaxHubBlocks)
		default:
			one, done := context.WithTimeout(ctx, actTimeout)
			problem = b.block(one, a)
			done()
		}
		if problem != "" {
			b.refused.Add(1)
		} else if !stands {
			n++
			b.blocked.Add(1)
		}
		outcomes = append(outcomes, &wardeonv1.ActionOutcome{Id: a.GetId(), Problem: problem})
	}
	return outcomes
}

// block does one of them. It returns why not, if it did not.
func (b *Blocker) block(ctx context.Context, a *wardeonv1.HostAction) string {
	if a.GetKind() != wardeonv1.ActionKind_ACTION_KIND_BLOCK_ADDRESS {
		return "a gateway blocks addresses and does nothing else"
	}
	ip, err := netip.ParseAddr(a.GetTarget())
	if err != nil || ip.Zone() != "" {
		return "that is no address"
	}
	ip = ip.Unmap()
	if a.GetSeconds() == 0 || a.GetSeconds() > uint64(MaxHubBlock/time.Second) {
		return "a block here lasts from a second to 31 days"
	}
	if why := b.list.Protected(ctx, ip); why != "" {
		return why
	}
	// #nosec G115 -- at most MaxHubBlock.
	if err := b.list.Block(ctx, a.GetId(), ip.String(), time.Duration(a.GetSeconds())*time.Second); err != nil {
		return err.Error()
	}
	return ""
}

// firstOf is as much of all as one answer is good for.
func firstOf[T any](all []T) []T { return all[:min(len(all), maxPerAnswer)] }

// errNoBlockList stands for whatever the database said, which is in the log
// and is nothing to show.
var errNoBlockList = errors.New("the block list could not be read or changed")

// lasts reports whether err is one that asking again soon does not change.
func lasts(err error) bool {
	switch connect.CodeOf(err) {
	case connect.CodeUnimplemented, connect.CodeNotFound, connect.CodeAlreadyExists,
		connect.CodeUnauthenticated, connect.CodePermissionDenied:
		return true
	default:
		return false
	}
}

func (b *Blocker) note(err error) {
	msg := blockerProblem(err)
	b.lastError.Store(&msg)
	b.lastErrorAt.Store(time.Now().UnixNano())
}

// blockerProblem is describe for a hub that is asked rather than told: in
// words an operator can act on, and never the raw error.
func blockerProblem(err error) string {
	if errors.Is(err, errNoBlockList) {
		return "The gateway's own block list could not be read or changed. Its log says why."
	}
	switch connect.CodeOf(err) {
	case connect.CodeUnauthenticated, connect.CodePermissionDenied:
		return "The hub refused the token. It must be the key the hub gave for this sender name."
	case connect.CodeAlreadyExists:
		return "Another gateway or agent asks the hub under the same sender name. Give each one a name and a key of its own."
	case connect.CodeUnimplemented, connect.CodeNotFound:
		return "The hub does not know how to ask for blocks. Update it, and check the hub URL."
	case connect.CodeDeadlineExceeded, connect.CodeUnavailable, connect.CodeCanceled:
		return "The hub could not be reached. The gateway keeps trying; what is blocked stays so until its time is over."
	default:
		return "The hub answered with an error. The gateway keeps trying."
	}
}
