// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package servicemtls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"path/filepath"
	"sync"
	"testing"

	"github.com/gsoultan/gateon/internal/db"
	"github.com/gsoultan/gateon/internal/db/stormdb"
	"github.com/gsoultan/gateon/internal/managedcert"
	"github.com/gsoultan/gateon/internal/servicetrust"
	gtls "github.com/gsoultan/gateon/internal/tls"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

const testKey = "0123456789abcdef0123456789abcdef"

// services is an in-memory service store whose save refuses a backend TLS
// configuration the proxy could not load, as the real one does.
type services struct {
	mu sync.Mutex
	m  map[string]*gateonv1.Service
}

func (s *services) ListPaginated(context.Context, int32, int32, string) ([]*gateonv1.Service, int32) {
	return nil, 0
}

func (s *services) GetService(_ context.Context, id string) (*gateonv1.Service, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[id]
	if !ok {
		return nil, false
	}
	return cloneService(v), true
}

func (s *services) SaveService(_ context.Context, v *gateonv1.Service) error {
	if err := gtls.ValidateClientConfig(v.GetTlsClientConfig()); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[v.GetId()] = cloneService(v)
	return nil
}

func (s *services) DeleteService(context.Context, string) error { return nil }

func cloneService(v *gateonv1.Service) *gateonv1.Service {
	out := &gateonv1.Service{Id: v.Id, Name: v.Name, BackendType: v.BackendType}
	for _, t := range v.WeightedTargets {
		out.WeightedTargets = append(out.WeightedTargets, &gateonv1.Target{Url: t.Url, Protocol: t.Protocol, Weight: t.Weight})
	}
	if c := v.TlsClientConfig; c != nil {
		out.TlsClientConfig = &gateonv1.TlsClientConfig{Enabled: c.Enabled, CertFile: c.CertFile, KeyFile: c.KeyFile,
			CaFile: c.CaFile, CrlFile: c.CrlFile, SkipVerify: c.SkipVerify, ServerName: c.ServerName,
			CertSelectionStrategy: c.CertSelectionStrategy, CertIdentities: c.CertIdentities}
	}
	return out
}

type env struct {
	svc   *Service
	store *services
	trust *servicetrust.Trust
}

func newEnv(t *testing.T) env {
	t.Helper()
	t.Setenv("GATEON_ENCRYPTION_KEY", testKey)
	url := filepath.Join(t.TempDir(), "mtls.db")
	database, dialect, err := db.Open(url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := db.Migrate(database, dialect); err != nil {
		t.Fatal(err)
	}
	st, err := stormdb.Open(context.Background(), url, database, dialect)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	trust, certs := servicetrust.New(st), managedcert.NewStore(st)
	store := &services{m: map[string]*gateonv1.Service{
		"api": {Id: "api", Name: "api", BackendType: "http", WeightedTargets: []*gateonv1.Target{
			{Url: "http://127.0.0.1:8080", Protocol: "http", Weight: 1},
			{Url: "h2c://10.0.0.13:9000", Protocol: "h2c", Weight: 1}}},
		"db": {Id: "db", Name: "db", BackendType: "tcp", WeightedTargets: []*gateonv1.Target{{Url: "10.0.0.20:5432"}}},
	}}
	dir := t.TempDir()
	svc := New(Deps{Services: store, Trust: func() *servicetrust.Trust { return trust },
		Certs: func() *managedcert.Store { return certs }, ClientDir: filepath.Join(dir, "managed"),
		TrustDir: filepath.Join(dir, "service-trust")})
	return env{svc: svc, store: store, trust: trust}
}

// instance serves TLS with cert and requires a client certificate signed
// by caPEM, as an instance set up from the dashboard's instructions does.
func instance(t *testing.T, certPEM, keyPEM, caPEM string) string {
	t.Helper()
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(caPEM))
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair},
		ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).Handshake()
				_ = c.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

// dial connects as the proxy would, with the service's saved backend TLS.
func dial(t *testing.T, cfg *gateonv1.TlsClientConfig, addr string) error {
	t.Helper()
	tc, err := gtls.CreateTLSClientConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tc.ServerName = "127.0.0.1"
	c, err := tls.Dial("tcp", addr, tc)
	if err != nil {
		return err
	}
	defer c.Close()
	// TLS 1.3 reports a refused client certificate on the first read.
	_, err = c.Read(make([]byte, 1))
	if errors.Is(err, net.ErrClosed) || err != nil && err.Error() == "EOF" {
		return nil
	}
	return err
}

func TestEnablingMakesTheProxyConnectToAnInstanceWithItsIssuedCertificate(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	saved, caPEM, err := e.svc.Enable(ctx, "api")
	if err != nil {
		t.Fatal(err)
	}
	if saved.WeightedTargets[0].Url != "https://127.0.0.1:8080" || saved.WeightedTargets[1].Url != "h2://10.0.0.13:9000" ||
		saved.WeightedTargets[0].Protocol != "https" || saved.WeightedTargets[1].Protocol != "h2" {
		t.Fatalf("targets %v", saved.WeightedTargets)
	}
	stored, _ := e.store.GetService(ctx, "api")
	if !e.svc.Enabled(stored) {
		t.Fatalf("the saved service does not present the gateway's certificate: %+v", stored.TlsClientConfig)
	}

	issued, _, err := e.svc.Issue(ctx, "api", "127.0.0.1:8080", "alice")
	if err != nil {
		t.Fatal(err)
	}
	addr := instance(t, issued.CertPEM, issued.KeyPEM, caPEM)
	if err := dial(t, stored.TlsClientConfig, addr); err != nil {
		t.Fatalf("the proxy could not reach an instance with its issued certificate: %v", err)
	}

	// Without the gateway's certificate the instance refuses the proxy.
	off, err := e.svc.Disable(ctx, "api")
	if err != nil || e.svc.Enabled(off) {
		t.Fatalf("disable %v %v", err, off.GetTlsClientConfig())
	}
	if err := dial(t, off.TlsClientConfig, addr); err == nil {
		t.Fatal("an instance requiring the gateway's certificate accepted a proxy that no longer presents it")
	}

	// A revoked instance is refused by the proxy.
	if _, _, err := e.svc.Enable(ctx, "api"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Revoke(ctx, "api", issued.Serial.Text(16)); err != nil {
		t.Fatal(err)
	}
	stored, _ = e.store.GetService(ctx, "api")
	if err := dial(t, stored.TlsClientConfig, addr); err == nil {
		t.Fatal("the proxy connected to an instance whose certificate was revoked")
	}
}

func TestRefusals(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if _, _, err := e.svc.Issue(ctx, "api", "10.9.9.9", "alice"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an address that is not a target: %v", err)
	}
	if _, _, err := e.svc.Enable(ctx, "db"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a TCP service: %v", err)
	}
	if _, _, err := e.svc.Enable(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown service: %v", err)
	}
	other := &gateonv1.Service{Id: "other", BackendType: "http", WeightedTargets: []*gateonv1.Target{{Url: "http://10.0.0.30:80"}}}
	_ = e.store.SaveService(ctx, other)
	issued, _, err := e.svc.Issue(ctx, "other", "10.0.0.30", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Revoke(ctx, "api", issued.Serial.Text(16)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoking another service's certificate through this one: %v", err)
	}
	none := New(Deps{Services: e.store})
	if _, err := none.List(ctx, "api", 0, 10); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("before setup: %v", err)
	}
}

func TestEnableIsRefusedWithoutAnEncryptionKey(t *testing.T) {
	e := newEnv(t)
	t.Setenv("GATEON_ENCRYPTION_KEY", "")
	if _, _, err := e.svc.Enable(context.Background(), "api"); !errors.Is(err, servicetrust.ErrNoEncryptionKey) {
		t.Fatalf("err %v", err)
	}
	if s, _ := e.store.GetService(context.Background(), "api"); s.TlsClientConfig != nil {
		t.Fatal("the service was changed although mutual TLS could not be turned on")
	}
}

func TestListShowsStateAndCertificates(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	l, err := e.svc.List(ctx, "api", 0, 10)
	if err != nil || l.MutualTLS || l.CAPEM != "" || l.Total != 0 {
		t.Fatalf("before: %+v %v", l, err)
	}
	if _, _, err := e.svc.Enable(ctx, "api"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.Issue(ctx, "api", "10.0.0.13", "alice"); err != nil {
		t.Fatal(err)
	}
	l, err = e.svc.List(ctx, "api", 0, 10)
	if err != nil || !l.MutualTLS || l.CAPEM == "" || l.Total != 1 || l.Certificates[0].IssuedBy != "alice" {
		t.Fatalf("after: %+v %v", l, err)
	}
}
