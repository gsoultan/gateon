// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package publish

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/gsoultan/gateon/internal/cloudflare"
	"github.com/gsoultan/gateon/internal/config"
	"github.com/gsoultan/gateon/internal/managedcert"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// objects is an in-memory store of one kind, standing in for a domain
// service. failSave makes the next save fail.
type objects[T interface {
	GetId() string
	GetName() string
}] struct {
	mu       sync.Mutex
	items    map[string]T
	setID    func(T, string)
	failSave bool
}

func newObjects[T interface {
	GetId() string
	GetName() string
}](setID func(T, string)) *objects[T] {
	return &objects[T]{items: map[string]T{}, setID: setID}
}

func (o *objects[T]) save(v T) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.failSave {
		return errors.New("refused")
	}
	if v.GetId() == "" {
		o.setID(v, uuid.NewString())
	}
	o.items[v.GetId()] = v
	return nil
}

func (o *objects[T]) list(search string) []T {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []T
	for _, v := range o.items {
		if strings.Contains(v.GetName(), search) {
			out = append(out, v)
		}
	}
	return out
}

func (o *objects[T]) get(id string) (T, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	v, ok := o.items[id]
	return v, ok
}

func (o *objects[T]) del(id string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.items, id)
	return nil
}

func (o *objects[T]) len() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.items)
}

type fakeRoutes struct{ *objects[*gateonv1.Route] }

// ListPaginated pages from 0, as the route registry does.
func (f fakeRoutes) ListPaginated(_ context.Context, page, pageSize int32, _ string, _ *config.RouteFilter) ([]*gateonv1.Route, int32) {
	l := f.list("")
	total := int32(len(l))
	if pageSize <= 0 {
		return l, total
	}
	start := min(page*pageSize, total)
	return l[start:min(start+pageSize, total)], total
}
func (f fakeRoutes) GetRoute(_ context.Context, id string) (*gateonv1.Route, bool) { return f.get(id) }
func (f fakeRoutes) SaveRoute(_ context.Context, r *gateonv1.Route) error          { return f.save(r) }
func (f fakeRoutes) DeleteRoute(_ context.Context, id string) error                { return f.del(id) }

type fakeServices struct{ *objects[*gateonv1.Service] }

func (f fakeServices) ListPaginated(_ context.Context, _, _ int32, search string) ([]*gateonv1.Service, int32) {
	l := f.list(search)
	return l, int32(len(l))
}
func (f fakeServices) GetService(_ context.Context, id string) (*gateonv1.Service, bool) {
	return f.get(id)
}
func (f fakeServices) SaveService(_ context.Context, v *gateonv1.Service) error { return f.save(v) }
func (f fakeServices) DeleteService(_ context.Context, id string) error         { return f.del(id) }

type fakeMiddlewares struct{ *objects[*gateonv1.Middleware] }

func (f fakeMiddlewares) ListPaginated(_ context.Context, _, _ int32, search string) ([]*gateonv1.Middleware, int32) {
	l := f.list(search)
	return l, int32(len(l))
}
func (f fakeMiddlewares) GetMiddleware(_ context.Context, id string) (*gateonv1.Middleware, bool) {
	return f.get(id)
}
func (f fakeMiddlewares) SaveMiddleware(_ context.Context, v *gateonv1.Middleware) error {
	return f.save(v)
}
func (f fakeMiddlewares) DeleteMiddleware(_ context.Context, id string) error { return f.del(id) }
func (f fakeMiddlewares) RoutesUsingMiddleware(context.Context, string) []*gateonv1.Route {
	return nil
}

type fakeTLSOptions struct{ *objects[*gateonv1.TLSOption] }

func (f fakeTLSOptions) ListPaginated(_ context.Context, _, _ int32, search string) ([]*gateonv1.TLSOption, int32) {
	l := f.list(search)
	return l, int32(len(l))
}
func (f fakeTLSOptions) GetTLSOption(_ context.Context, id string) (*gateonv1.TLSOption, bool) {
	return f.get(id)
}
func (f fakeTLSOptions) SaveTLSOption(_ context.Context, v *gateonv1.TLSOption) error {
	return f.save(v)
}
func (f fakeTLSOptions) DeleteTLSOption(_ context.Context, id string) error { return f.del(id) }

type fakeEntrypoints struct {
	config.EntryPointStore
	eps []*gateonv1.EntryPoint
}

func (f fakeEntrypoints) List(context.Context) []*gateonv1.EntryPoint { return f.eps }

type fakeIssuer struct {
	mu      sync.Mutex
	issued  int
	issuers []managedcert.Issuer
	revoked []string
	fail    bool
}

func (f *fakeIssuer) Issue(_ context.Context, c managedcert.Certificate) (managedcert.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return c, errors.New("cloudflare: rate limited")
	}
	f.issued++
	f.issuers = append(f.issuers, c.Issuer)
	c.CertPEM, c.KeyPEM, c.ProviderCertID = "CERT", "KEY", ""
	switch c.Issuer {
	case managedcert.IssuerCloudflareOriginCA:
		c.ProviderCertID = "cf-cert-1"
	case managedcert.IssuerGateonOriginPull:
		c.ProviderCertID = fmt.Sprintf("aop-%d", f.issued)
	}
	return c, nil
}

func (f *fakeIssuer) Revoke(_ context.Context, c managedcert.Certificate) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked = append(f.revoked, c.ProviderCertID)
	return nil
}

// fakeZone is a Cloudflare zone example.com the token can see.
type fakeZone struct {
	mu          sync.Mutex
	records     map[string]cloudflare.DNSRecord
	originPulls bool
	failDNS     bool
	sslMode     string
}

func (z *fakeZone) serve(w http.ResponseWriter, r *http.Request) {
	z.mu.Lock()
	defer z.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/client/v4")
	write := func(result any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": result})
	}
	switch {
	case path == "/zones":
		if r.URL.Query().Get("name") == "example.com" {
			write([]map[string]string{{"id": "z1", "name": "example.com", "status": "active", "type": "full"}})
			return
		}
		write([]any{})
	case path == "/zones/z1/settings/ssl":
		write(map[string]string{"value": z.sslMode})
	case path == "/zones/z1/settings/tls_client_auth" && r.Method == http.MethodGet:
		write(map[string]string{"value": map[bool]string{true: "on", false: "off"}[z.originPulls]})
	case path == "/zones/z1/settings/tls_client_auth":
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		z.originPulls = body["value"] == "on"
		write(body)
	case path == "/zones/z1/dns_records" && r.Method == http.MethodGet:
		var out []cloudflare.DNSRecord
		for _, rec := range z.records {
			if rec.Name == r.URL.Query().Get("name") {
				out = append(out, rec)
			}
		}
		write(out)
	case path == "/zones/z1/dns_records":
		if z.failDNS {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []map[string]any{{"code": 10000, "message": "Authentication error"}}})
			return
		}
		var rec cloudflare.DNSRecord
		_ = json.NewDecoder(r.Body).Decode(&rec)
		rec.ID = uuid.NewString()
		z.records[rec.ID] = rec
		write(rec)
	case strings.HasPrefix(path, "/zones/z1/dns_records/") && r.Method == http.MethodDelete:
		delete(z.records, filepath.Base(path))
		write(map[string]string{})
	default:
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []map[string]any{{"code": 7003, "message": "no route " + path}}})
	}
}

// env is a publish service over fakes, with example.com on Cloudflare.
type env struct {
	svc      *Service
	zone     *fakeZone
	issuer   *fakeIssuer
	routes   fakeRoutes
	services fakeServices
	mws      fakeMiddlewares
	opts     fakeTLSOptions
	globals  *config.GlobalRegistry
	certs    *managedcert.Store
	reloads  int
}

func newEnv(t *testing.T, withToken bool) *env {
	t.Helper()
	e := &env{zone: &fakeZone{records: map[string]cloudflare.DNSRecord{}, sslMode: "strict"}, issuer: &fakeIssuer{}}
	srv := httptest.NewServer(http.HandlerFunc(e.zone.serve))
	t.Cleanup(srv.Close)
	target, _ := url.Parse(srv.URL)
	hc := &http.Client{Transport: rewrite{target: target}}
	cf := func() *cloudflare.Client {
		if !withToken {
			return nil
		}
		return cloudflare.NewWithHTTPClient("tok", hc)
	}
	e.routes = fakeRoutes{newObjects(func(v *gateonv1.Route, id string) { v.Id = id })}
	e.services = fakeServices{newObjects(func(v *gateonv1.Service, id string) { v.Id = id })}
	e.mws = fakeMiddlewares{newObjects(func(v *gateonv1.Middleware, id string) { v.Id = id })}
	e.opts = fakeTLSOptions{newObjects(func(v *gateonv1.TLSOption, id string) { v.Id = id })}
	e.globals = config.NewGlobalRegistry(filepath.Join(t.TempDir(), "global.json"))
	e.certs = openCertStore(t)
	e.svc = New(Deps{
		Routes: e.routes, Services: e.services, Middlewares: e.mws, TLSOptions: e.opts, Globals: e.globals,
		Entrypoints: fakeEntrypoints{eps: []*gateonv1.EntryPoint{
			{Id: "https", Address: ":443", Tls: &gateonv1.TlsConfig{Enabled: true}},
			{Id: "http", Address: ":80"},
		}},
		Zones: ZoneDetector{Cloudflare: cf, LookupNS: func(context.Context, string) ([]*net.NS, error) {
			return []*net.NS{{Host: "ns1.registrar.example."}}, nil
		}},
		Cloudflare: cf, Certs: func() *managedcert.Store { return e.certs }, Issuer: e.issuer,
		CertDir: t.TempDir(), PublicAddress: func(context.Context) string { return "203.0.113.4" },
		InvalidateTLS: func() { e.reloads++ },
	})
	return e
}

func cfRecord(name, content string, proxied bool) cloudflare.DNSRecord {
	return cloudflare.DNSRecord{ID: "r1", Type: "A", Name: name, Content: content, Proxied: proxied}
}

// fakePullCA is the gateway's origin-pull CA: available unless err is set.
type fakePullCA struct {
	err       error
	installed int
}

func (f *fakePullCA) Available(context.Context) error { return f.err }

func (f *fakePullCA) Install(context.Context) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	f.installed++
	return "/data/certs/service-trust/origin-pull-ca.crt", nil
}

// withZonePull gives e's publish service an origin-pull CA.
func withZonePull(e *env) *fakePullCA {
	f := &fakePullCA{}
	e.svc.d.OriginPull = f
	return f
}
