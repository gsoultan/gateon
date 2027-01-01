// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package publish

import (
	"context"
	"errors"
	"fmt"

	"github.com/gsoultan/gateon/internal/logger"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// run is one apply: the result being built and how to undo what was done.
type run struct {
	p      *plan
	res    *gateonv1.PublishResult
	undo   []undoStep
	certID string // the Certificate entry attached to the route
}

type undoStep struct {
	step *gateonv1.PublishStep
	do   func(ctx context.Context) error
}

// done records a step that succeeded and how to undo it; undo may be nil
// for a step that created nothing.
func (r *run) done(kind, name, id string, undo func(ctx context.Context) error) {
	st := &gateonv1.PublishStep{Kind: kind, Action: actionCreate, Name: name, Id: id, Outcome: "done"}
	r.res.Steps = append(r.res.Steps, st)
	if undo != nil {
		r.undo = append(r.undo, undoStep{step: st, do: undo})
	}
}

// Apply re-plans req, refuses if the plan is not the one with planHash, and
// creates what it says in order: certificate, service, policies, route, DNS
// record, so nothing is reachable before what it needs exists. On failure
// it undoes what it created, in reverse (ADR 0115, section 4).
func (s *Service) Apply(ctx context.Context, req *gateonv1.PublishRequest, planHash string) (*gateonv1.PublishResult, error) {
	sp, err := normalize(req)
	if err != nil {
		return nil, err
	}
	release, err := s.acquire(sp.host)
	if err != nil {
		return nil, err
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	p, err := s.plan(ctx, req)
	if err != nil {
		return nil, err
	}
	if len(p.out.GetBlockers()) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrBlocked, p.out.GetBlockers()[0])
	}
	if planHash != p.out.GetPlanHash() {
		return nil, ErrPlanChanged
	}
	r := &run{p: p, res: &gateonv1.PublishResult{}}
	if err := s.applySteps(ctx, r); err != nil {
		s.rollback(context.WithoutCancel(ctx), r, err)
		return r.res, nil
	}
	r.res.Ok = true
	r.res.Url = "https://" + p.s.host + p.s.path
	return r.res, nil
}

func (s *Service) applySteps(ctx context.Context, r *run) error {
	steps := []func(context.Context, *run) error{
		s.applyCertificate, s.applyService, s.applyMutualTLS, s.applyMiddlewares, s.applyTLSOption,
		s.applyZonePull, s.applyZoneSetting, s.applyRoute, s.applyDNS,
	}
	for _, step := range steps {
		if err := step(ctx, r); err != nil {
			return err
		}
	}
	s.warmACME(ctx, r)
	return nil
}

// rollback undoes what r created, newest first, and says what happened to
// each. A step that could not be undone is reported, never left silently.
func (s *Service) rollback(ctx context.Context, r *run, cause error) {
	r.res.RolledBack = true
	r.res.Error = cause.Error()
	r.res.Steps = append(r.res.Steps, &gateonv1.PublishStep{Outcome: "failed", Error: cause.Error()})
	for i := len(r.undo) - 1; i >= 0; i-- {
		u := r.undo[i]
		if err := u.do(ctx); err != nil {
			u.step.Outcome, u.step.Error = "rollback_failed", err.Error()
			logger.L.LogWarn("publish: undoing a step failed; remove it by hand",
				"kind", u.step.GetKind(), "name", u.step.GetName(), "id", u.step.GetId(), "error", err)
			continue
		}
		u.step.Outcome = "rolled_back"
	}
}

// stepError names the step that failed, for the operator.
func stepError(what string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", what, err)
}

var errNoStore = errors.New("gateon has no database yet; finish setup first")

func errorsJoin(errs ...error) error { return errors.Join(errs...) }
