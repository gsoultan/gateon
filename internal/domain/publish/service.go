// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package publish

import (
	"context"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/gsoultan/gateon/internal/cloudflare"
	"github.com/gsoultan/gateon/internal/config"
	"github.com/gsoultan/gateon/internal/domain/middleware"
	"github.com/gsoultan/gateon/internal/domain/route"
	"github.com/gsoultan/gateon/internal/domain/service"
	domaintls "github.com/gsoultan/gateon/internal/domain/tls"
	"github.com/gsoultan/gateon/internal/managedcert"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// maxConcurrent is how many publishes may run at once; a further one is
// refused rather than queued, since each holds API calls and a deadline.
const maxConcurrent = 4

// defaultTimeout bounds one publish; GATEON_PUBLISH_TIMEOUT overrides it on
// every tier.
const defaultTimeout = 120 * time.Second

// ErrBusy is returned when maxConcurrent publishes are already running, or
// one for the same host is.
var ErrBusy = errors.New("another publish is running; try again in a moment")

// ErrPlanChanged is returned when the plan computed at apply time differs
// from the one the operator reviewed. Transports answer FailedPrecondition.
var ErrPlanChanged = errors.New("what publishing would do has changed since it was reviewed; review the plan again")

// ErrBlocked is returned when the plan has blockers.
var ErrBlocked = errors.New("the plan has blockers")

// CertIssuer obtains and revokes certificates the gateway manages.
type CertIssuer interface {
	Issue(ctx context.Context, c managedcert.Certificate) (managedcert.Certificate, error)
	Revoke(ctx context.Context, c managedcert.Certificate) error
}

// Deps are what publishing writes through. Every object is saved through
// its own domain service, so it is validated exactly as a hand-made one.
type Deps struct {
	Routes      route.Service
	Services    service.Service
	Middlewares middleware.Service
	TLSOptions  domaintls.Service
	Globals     config.GlobalConfigStore
	Entrypoints config.EntryPointStore
	Zones       ZoneDetector
	// Cloudflare returns a client for the saved token, or nil.
	Cloudflare func() *cloudflare.Client
	// Certs returns the managed-certificate store, or nil before setup.
	Certs   func() *managedcert.Store
	Issuer  CertIssuer
	CertDir string
	// PublicAddress is the gateway's public address, or "".
	PublicAddress func(ctx context.Context) string
	// InvalidateTLS reloads TLS after a certificate or client authority is
	// added to or removed from the global settings. Optional.
	InvalidateTLS func()
	// WarmACME obtains the Let's Encrypt certificate for host now, rather
	// than on the first visit. Optional.
	WarmACME func(ctx context.Context, host string) error
	// MutualTLS turns on mutual TLS to a service just created. Optional; a
	// request for it without one is blocked at planning.
	MutualTLS func(ctx context.Context, serviceID string) error
	// OriginPull is the gateway's origin-pull CA. Optional; without it, a
	// route that accepts only Cloudflare checks for Cloudflare's shared
	// origin-pull certificate.
	OriginPull OriginPullCA
}

// Service plans and applies publishes. It is safe for concurrent use.
type Service struct {
	d       Deps
	slots   chan struct{}
	mu      sync.Mutex
	running map[string]bool // hosts being published; at most maxConcurrent
	timeout time.Duration
}

// New returns a Service over d.
func New(d Deps) *Service {
	timeout := defaultTimeout
	if v, err := time.ParseDuration(os.Getenv("GATEON_PUBLISH_TIMEOUT")); err == nil && v > 0 {
		timeout = v
	}
	return &Service{d: d, slots: make(chan struct{}, maxConcurrent), running: map[string]bool{}, timeout: timeout}
}

// acquire takes a slot and the host, or refuses.
func (s *Service) acquire(host string) (release func(), err error) {
	select {
	case s.slots <- struct{}{}:
	default:
		return nil, ErrBusy
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running[host] {
		<-s.slots
		return nil, ErrBusy
	}
	s.running[host] = true
	return func() {
		s.mu.Lock()
		delete(s.running, host)
		s.mu.Unlock()
		<-s.slots
	}, nil
}

func (s *Service) cloudflare() *cloudflare.Client {
	if s.d.Cloudflare == nil {
		return nil
	}
	return s.d.Cloudflare()
}

func (s *Service) certs() *managedcert.Store {
	if s.d.Certs == nil {
		return nil
	}
	return s.d.Certs()
}

// updateGlobals stores conf and reloads TLS, which reads certificates and
// client authorities from it.
func (s *Service) updateGlobals(ctx context.Context, conf *gateonv1.GlobalConfig) error {
	if err := s.d.Globals.Update(ctx, conf); err != nil {
		return err
	}
	if s.d.InvalidateTLS != nil {
		s.d.InvalidateTLS()
	}
	return nil
}
