// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package route

import (
	"context"
	"errors"
	"testing"

	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// fakePreparer records the order it ran in and how the save ended.
type fakePreparer struct {
	err      error
	order    *[]string
	finished []bool
}

func (p *fakePreparer) AuthorizeRouteSave(context.Context, *gateonv1.Route) error {
	*p.order = append(*p.order, "guard")
	return nil
}

func (p *fakePreparer) PrepareRouteCertificate(_ context.Context, rt *gateonv1.Route) (func(context.Context, bool), error) {
	*p.order = append(*p.order, "prepare")
	if p.err != nil {
		return nil, p.err
	}
	rt.Tls = &gateonv1.RouteTLSConfig{CertificateIds: []string{"managed-1"}}
	return func(_ context.Context, saved bool) { p.finished = append(p.finished, saved) }, nil
}

// TestSaveRouteObtainsTheCertificateAfterTheGuards and stores what it got.
func TestSaveRouteObtainsTheCertificateAfterTheGuards(t *testing.T) {
	store, order := newFakeRouteStore(), []string{}
	refusing := &fakeRouteGuard{err: errors.New("needs an administrator")}
	p := &fakePreparer{order: &order}
	rt := &gateonv1.Route{ServiceId: "svc-1", Rule: "Host(`a.example.com`)"}

	if err := NewService(store, &recordingInvalidator{}, nil, p, refusing).SaveRoute(context.Background(), rt); err == nil {
		t.Fatal("refused save succeeded")
	}
	if len(order) != 1 || order[0] != "guard" || len(p.finished) != 0 {
		t.Fatalf("a refused save reached the preparer: %v %v", order, p.finished)
	}

	order = order[:0]
	if err := NewService(store, &recordingInvalidator{}, nil, p).SaveRoute(context.Background(), rt); err != nil {
		t.Fatal(err)
	}
	if got := store.saved[rt.Id].GetTls().GetCertificateIds(); len(got) != 1 || len(p.finished) != 1 || !p.finished[0] {
		t.Fatalf("stored %v, finished %v", got, p.finished)
	}
}

// TestSaveRouteGivesTheCertificateBackWhenTheStoreFails, and a preparer
// that fails stores nothing.
func TestSaveRouteGivesTheCertificateBackWhenTheStoreFails(t *testing.T) {
	store, order := newFakeRouteStore(), []string{}
	store.updateErr = errors.New("disk full")
	p := &fakePreparer{order: &order}
	if err := NewService(store, &recordingInvalidator{}, nil, p).SaveRoute(context.Background(),
		&gateonv1.Route{ServiceId: "svc-1", Rule: "Host(`a.example.com`)"}); err == nil {
		t.Fatal("failed store reported success")
	}
	if len(p.finished) != 1 || p.finished[0] {
		t.Fatalf("finished %v, want one false", p.finished)
	}

	store.updateErr = nil
	p = &fakePreparer{order: &order, err: errors.New("cloudflare refused")}
	if err := NewService(store, &recordingInvalidator{}, nil, p).SaveRoute(context.Background(),
		&gateonv1.Route{ServiceId: "svc-1", Rule: "Host(`a.example.com`)"}); !errors.Is(err, p.err) {
		t.Fatalf("err = %v", err)
	}
	if len(store.saved) != 0 {
		t.Fatal("a route whose certificate failed was stored")
	}
}
