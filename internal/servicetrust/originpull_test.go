// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package servicetrust

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gsoultan/gateon/internal/cloudflare"
	"github.com/gsoultan/gateon/internal/managedcert"
	"github.com/gsoultan/gateon/internal/tls/serviceca"
)

// fakeOriginPulls is a zone's origin_tls_client_auth API: uploads start
// pending for pendingReads reads, then turn active.
type fakeOriginPulls struct {
	mu           sync.Mutex
	uploads      map[string]map[string]string
	reads        map[string]int
	pendingReads int
	deleted      []string
	next         int
}

func (f *fakeOriginPulls) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	switch r.Method {
	case http.MethodPost:
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.next++
		id = "aop" + string(rune('0'+f.next))
		f.uploads[id] = body
		writeResult(w, map[string]string{"id": id, "status": f.status(id)})
	case http.MethodGet:
		f.reads[id]++
		writeResult(w, map[string]string{"id": id, "status": f.status(id)})
	case http.MethodDelete:
		delete(f.uploads, id)
		f.deleted = append(f.deleted, id)
		writeResult(w, map[string]string{"id": id})
	}
}

func (f *fakeOriginPulls) status(id string) string {
	if f.reads[id] < f.pendingReads {
		return "pending_deployment"
	}
	return "active"
}

func writeResult(w http.ResponseWriter, v any) {
	b, _ := json.Marshal(map[string]any{"success": true, "result": v})
	_, _ = w.Write(b)
}

type rewrite struct{ target *url.URL }

func (rw rewrite) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL.Scheme, r.URL.Host = rw.target.Scheme, rw.target.Host
	return http.DefaultTransport.RoundTrip(r)
}

func originPullEnv(t *testing.T, tr *Trust) (OriginPullIssuer, *fakeOriginPulls) {
	t.Helper()
	f := &fakeOriginPulls{uploads: map[string]map[string]string{}, reads: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	target, _ := url.Parse(srv.URL)
	cf := cloudflare.NewWithHTTPClient("tok", &http.Client{Transport: rewrite{target}})
	return OriginPullIssuer{Trust: func() *Trust { return tr }, Cloudflare: func() *cloudflare.Client { return cf }}, f
}

func zoneWant() managedcert.Certificate {
	return managedcert.Certificate{ID: "origin-pull-z1", Hosts: []string{"example.com"}, ZoneID: "z1",
		Issuer: managedcert.IssuerGateonOriginPull}
}

// handshake runs a TLS handshake against a server that requires a client
// certificate from caPEM, presenting clientCert, and returns its error.
func handshake(t *testing.T, caPEM string, clientCert tls.Certificate) error {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(caPEM))
	serverCert, roots := testServer(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{serverCert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		done <- c.(*tls.Conn).Handshake()
	}()
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: roots,
		Certificates: []tls.Certificate{clientCert}, MinVersion: tls.VersionTLS13})
	if err == nil {
		_, _ = conn.Read(make([]byte, 1)) // TLS 1.3 reports a refused client certificate on the first read
		_ = conn.Close()
	}
	return <-done
}

// testServer is a server certificate for 127.0.0.1 and the pool that
// verifies it.
func testServer(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caPEM, caKey, err := serviceca.NewNamedAuthority(time.Now(), "test server CA")
	if err != nil {
		t.Fatal(err)
	}
	ca, err := serviceca.ParseAuthority(caPEM, caKey)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := ca.IssueInstance(time.Now(), []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	return pair(t, issued.CertPEM, issued.KeyPEM), roots
}

func pair(t *testing.T, certPEM, keyPEM string) tls.Certificate {
	t.Helper()
	c, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The point of the zone's own certificate: a route that trusts this
// gateway's origin-pull CA accepts what Cloudflare presents for a zone the
// gateway uploaded to, and refuses a certificate any other CA signed -- the
// service CA's client certificate, and another gateway's origin-pull CA,
// which stands for every other Cloudflare customer's zone.
func TestOnlyTheZonesOwnOriginPullCertificatePassesTheRoute(t *testing.T) {
	t.Setenv("GATEON_ENCRYPTION_KEY", testKey)
	onEachEngine(t, func(t *testing.T, tr *Trust, _ *sql.DB) {
		ctx := context.Background()
		if _, err := tr.IssueOriginPull(ctx, "z1", "example.com"); err == nil {
			t.Fatal("a zone's certificate was signed before the CA existed")
		}
		caPEM, err := tr.OriginPullCA(ctx)
		if err != nil {
			t.Fatal(err)
		}
		serviceCA, _, err := tr.CACertificate(ctx)
		if err != nil || serviceCA == caPEM {
			t.Fatalf("the origin-pull CA is the service CA (%v)", err)
		}
		zone, err := tr.IssueOriginPull(ctx, "z1", "example.com")
		if err != nil {
			t.Fatal(err)
		}
		if err := handshake(t, caPEM, pair(t, zone.CertPEM, zone.KeyPEM)); err != nil {
			t.Fatalf("the zone's certificate was refused: %v", err)
		}
		client, err := tr.IssueClient(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := handshake(t, caPEM, pair(t, client.CertPEM, client.KeyPEM)); err == nil {
			t.Fatal("the service CA's client certificate passed as Cloudflare")
		}
		if err := handshake(t, serviceCA, pair(t, zone.CertPEM, zone.KeyPEM)); err == nil {
			t.Fatal("a zone's certificate passed as the gateway's client certificate")
		}
		other, _ := open(t, filepath.Join(t.TempDir(), "other.db"))
		if _, err := other.OriginPullCA(ctx); err != nil {
			t.Fatal(err)
		}
		foreign, err := other.IssueOriginPull(ctx, "z9", "attacker.example")
		if err != nil {
			t.Fatal(err)
		}
		if err := handshake(t, caPEM, pair(t, foreign.CertPEM, foreign.KeyPEM)); err == nil {
			t.Fatal("another origin-pull CA's certificate passed")
		}
	})
}

func TestTheOriginPullCAKeyIsNeverStoredInTheClear(t *testing.T) {
	t.Setenv("GATEON_ENCRYPTION_KEY", "")
	tr, _ := open(t, filepath.Join(t.TempDir(), "trust.db"))
	files := OriginPullFiles{Trust: func() *Trust { return tr }, Dir: t.TempDir()}
	if err := files.Available(context.Background()); !errors.Is(err, ErrOriginPullNoKey) {
		t.Fatalf("Available = %v", err)
	}
	if _, err := files.Install(context.Background()); !errors.Is(err, ErrOriginPullNoKey) {
		t.Fatalf("Install = %v", err)
	}
	if _, ok, _ := tr.ExistingOriginPullCA(context.Background()); ok {
		t.Fatal("the CA was created without a key to seal it")
	}
}

// The issuer uploads the certificate with its key and returns only once
// Cloudflare presents it, so a renewal never removes the certificate being
// presented before its successor is.
func TestTheZonesCertificateIsUploadedAndWaitedFor(t *testing.T) {
	t.Setenv("GATEON_ENCRYPTION_KEY", testKey)
	tr, _ := open(t, filepath.Join(t.TempDir(), "trust.db"))
	ctx := context.Background()
	caPEM, err := tr.OriginPullCA(ctx)
	if err != nil {
		t.Fatal(err)
	}
	iss, cf := originPullEnv(t, tr)
	cf.pendingReads = 1
	got, err := iss.Issue(ctx, zoneWant())
	if err != nil {
		t.Fatal(err)
	}
	up := cf.uploads[got.ProviderCertID]
	if up["certificate"] != got.CertPEM || up["private_key"] != got.KeyPEM || cf.reads[got.ProviderCertID] < 1 {
		t.Fatalf("uploaded %v, reads %d", up != nil, cf.reads[got.ProviderCertID])
	}
	if got.Issuer != managedcert.IssuerGateonOriginPull || got.Issuer.Served() ||
		!got.RenewAfter.Equal(got.NotAfter.Add(-originPullRenewBefore)) {
		t.Fatalf("issuer %q, renew %v, not after %v", got.Issuer, got.RenewAfter, got.NotAfter)
	}
	leaf, _ := serviceca.ParseCert(got.CertPEM)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(caPEM))
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}
	if err := iss.Revoke(ctx, got); err != nil || len(cf.uploads) != 0 {
		t.Fatalf("revoke: %v, left %d", err, len(cf.uploads))
	}
}

// An upload Cloudflare never starts presenting is taken back, and the
// issue fails, rather than leaving a certificate the renewer would replace
// the presented one with.
func TestAnUploadThatNeverTurnsActiveIsTakenBack(t *testing.T) {
	t.Setenv("GATEON_ENCRYPTION_KEY", testKey)
	tr, _ := open(t, filepath.Join(t.TempDir(), "trust.db"))
	ctx := context.Background()
	if _, err := tr.OriginPullCA(ctx); err != nil {
		t.Fatal(err)
	}
	iss, cf := originPullEnv(t, tr)
	cf.pendingReads = 1 << 30
	ctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if _, err := iss.Issue(ctx, zoneWant()); err == nil {
		t.Fatal("an upload that never turned active was accepted")
	}
	if len(cf.uploads) != 0 || len(cf.deleted) != 1 {
		t.Fatalf("left %d uploads, deleted %v", len(cf.uploads), cf.deleted)
	}
}

// Every node writes the origin-pull CA the route's client authority names,
// once it exists, and never creates it.
func TestEveryNodeWritesTheOriginPullCA(t *testing.T) {
	t.Setenv("GATEON_ENCRYPTION_KEY", testKey)
	tr, _ := open(t, filepath.Join(t.TempDir(), "trust.db"))
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "service-trust")
	k := &Keeper{Trust: func() *Trust { return tr }, Dir: dir}
	k.Pass(ctx)
	if _, ok, _ := tr.ExistingOriginPullCA(ctx); ok {
		t.Fatal("a node created the origin-pull CA")
	}
	files := OriginPullFiles{Trust: func() *Trust { return tr }, Dir: t.TempDir()}
	if err := files.Available(ctx); err != nil {
		t.Fatal(err)
	}
	path, err := files.Install(ctx)
	if err != nil {
		t.Fatal(err)
	}
	installed, _ := os.ReadFile(path)
	k.Pass(ctx)
	written, err := os.ReadFile(filepath.Join(dir, OriginPullCAFile))
	if err != nil || string(written) != string(installed) {
		t.Fatalf("the node's copy differs from the installed CA: %v", err)
	}
}
