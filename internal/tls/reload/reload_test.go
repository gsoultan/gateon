// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package reload

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gsoultan/gateon/internal/tls/serviceca"
)

type fixture struct {
	ca  *serviceca.Authority
	dir string
	now time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	now := time.Now()
	c, k, err := serviceca.NewAuthority(now)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := serviceca.ParseAuthority(c, k)
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{ca: ca, dir: t.TempDir(), now: now}
}

func (f *fixture) write(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(f.dir, name)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, p); err != nil {
		t.Fatal(err)
	}
	return p
}

// handshake connects a client using cfg to a server that requires a client
// certificate from the CA, and returns the serial the server saw.
func (f *fixture) handshake(t *testing.T, cfg *tls.Config, server serviceca.Issued) (*big.Int, error) {
	t.Helper()
	pair, err := tls.X509KeyPair([]byte(server.CertPEM), []byte(server.KeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(f.ca.Cert)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	seen := make(chan *big.Int, 1)
	go func() {
		defer close(seen)
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		s := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{pair},
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13})
		if s.Handshake() == nil && len(s.ConnectionState().PeerCertificates) > 0 {
			seen <- s.ConnectionState().PeerCertificates[0].SerialNumber
		}
		_ = s.Close()
	}()
	cliConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliConn.Close() }()
	cfg = cfg.Clone()
	cfg.RootCAs, cfg.ServerName, cfg.MinVersion = pool, "10.0.0.12", tls.VersionTLS13
	c := tls.Client(cliConn, cfg)
	err = c.Handshake()
	_ = c.Close()
	return <-seen, err
}

// The regression this package exists for: a backend transport built once
// kept presenting the certificate it loaded, so a certificate renewed on disk
// every 30 days expired inside a running pool.
func TestARenewedClientCertificateIsPresentedWithoutRebuilding(t *testing.T) {
	f := newFixture(t)
	first, _ := f.ca.IssueClient(f.now)
	certPath, keyPath := f.write(t, "c.crt", first.CertPEM), f.write(t, "c.key", first.KeyPEM)
	pair, err := NewKeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	clock := f.now
	pair.now = func() time.Time { return clock }
	cfg := &tls.Config{GetClientCertificate: pair.Certificate}
	server, _ := f.ca.IssueInstance(f.now, []string{"10.0.0.12"})

	got, err := f.handshake(t, cfg, server)
	if err != nil || got.Cmp(first.Serial) != 0 {
		t.Fatalf("first handshake presented %v, %v", got, err)
	}

	renewed, _ := f.ca.IssueClient(f.now)
	f.write(t, "c.key", renewed.KeyPEM)
	f.write(t, "c.crt", renewed.CertPEM)
	if got, _ := f.handshake(t, cfg, server); got.Cmp(first.Serial) != 0 {
		t.Fatalf("looked at the files again before the interval: %v", got)
	}
	clock = clock.Add(Interval + time.Second)
	if got, err := f.handshake(t, cfg, server); err != nil || got.Cmp(renewed.Serial) != 0 {
		t.Fatalf("after the interval presented %v, %v; want the renewed %v", got, err, renewed.Serial)
	}
}

func TestAHalfWrittenRenewalKeepsThePreviousPair(t *testing.T) {
	f := newFixture(t)
	first, _ := f.ca.IssueClient(f.now)
	certPath, keyPath := f.write(t, "c.crt", first.CertPEM), f.write(t, "c.key", first.KeyPEM)
	pair, _ := NewKeyPair(certPath, keyPath)
	clock := f.now.Add(Interval + time.Second)
	pair.now = func() time.Time { return clock }
	var told error
	pair.OnError = func(err error) { told = err }

	renewed, _ := f.ca.IssueClient(f.now)
	f.write(t, "c.key", renewed.KeyPEM) // the certificate is not written yet
	got, err := pair.Certificate(nil)
	if err != nil || told == nil {
		t.Fatalf("err %v told %v", err, told)
	}
	leaf, _ := x509.ParseCertificate(got.Certificate[0])
	if leaf.SerialNumber.Cmp(first.Serial) != 0 {
		t.Fatal("a mismatched pair replaced the working one")
	}
}

func (f *fixture) crl(t *testing.T, number int64, at time.Time, revoked ...*big.Int) string {
	t.Helper()
	var entries []x509.RevocationListEntry
	for _, s := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: s, RevocationTime: at})
	}
	pemCRL, err := f.ca.RevocationList(at, number, entries)
	if err != nil {
		t.Fatal(err)
	}
	return f.write(t, "ca.crl", pemCRL)
}

func TestARevokedServiceIsRefusedAndOthersAreNot(t *testing.T) {
	f := newFixture(t)
	client, _ := f.ca.IssueClient(f.now)
	pair, _ := tls.X509KeyPair([]byte(client.CertPEM), []byte(client.KeyPEM))
	good, _ := f.ca.IssueInstance(f.now, []string{"10.0.0.12"})
	bad, _ := f.ca.IssueInstance(f.now, []string{"10.0.0.12"})
	crl, err := NewCRL(f.crl(t, 1, f.now, bad.Serial))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}, VerifyConnection: crl.Verify}
	if _, err := f.handshake(t, cfg, good); err != nil {
		t.Fatalf("an unrevoked service was refused: %v", err)
	}
	if _, err := f.handshake(t, cfg, bad); !errors.Is(err, ErrRevoked) {
		t.Fatalf("a revoked service: %v", err)
	}
}

func TestARevocationReachesOpenPoolsWithinTheInterval(t *testing.T) {
	f := newFixture(t)
	client, _ := f.ca.IssueClient(f.now)
	pair, _ := tls.X509KeyPair([]byte(client.CertPEM), []byte(client.KeyPEM))
	svc, _ := f.ca.IssueInstance(f.now, []string{"10.0.0.12"})
	crl, _ := NewCRL(f.crl(t, 1, f.now))
	clock := f.now
	crl.now = func() time.Time { return clock }
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}, VerifyConnection: crl.Verify}
	if _, err := f.handshake(t, cfg, svc); err != nil {
		t.Fatal(err)
	}
	f.crl(t, 2, f.now, svc.Serial)
	clock = clock.Add(Interval + time.Second)
	if _, err := f.handshake(t, cfg, svc); !errors.Is(err, ErrRevoked) {
		t.Fatalf("after re-signing: %v", err)
	}
}

func TestAnOutOfDateListRefusesEveryService(t *testing.T) {
	f := newFixture(t)
	client, _ := f.ca.IssueClient(f.now)
	pair, _ := tls.X509KeyPair([]byte(client.CertPEM), []byte(client.KeyPEM))
	svc, _ := f.ca.IssueInstance(f.now, []string{"10.0.0.12"})
	crl, _ := NewCRL(f.crl(t, 1, f.now))
	crl.now = func() time.Time { return f.now.Add(serviceca.CRLLifetime + time.Minute) }
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}, VerifyConnection: crl.Verify}
	if _, err := f.handshake(t, cfg, svc); !errors.Is(err, ErrStaleCRL) {
		t.Fatalf("a stale list: %v", err)
	}
}

func TestAListFromAnotherCAIsRefused(t *testing.T) {
	f := newFixture(t)
	other := newFixture(t)
	client, _ := f.ca.IssueClient(f.now)
	pair, _ := tls.X509KeyPair([]byte(client.CertPEM), []byte(client.KeyPEM))
	svc, _ := f.ca.IssueInstance(f.now, []string{"10.0.0.12"})
	other.dir = f.dir
	crl, _ := NewCRL(other.crl(t, 1, f.now))
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}, VerifyConnection: crl.Verify}
	if _, err := f.handshake(t, cfg, svc); err == nil {
		t.Fatal("a list signed by another CA was trusted")
	}
}

func TestAnOversizedListIsRefused(t *testing.T) {
	f := newFixture(t)
	p := f.write(t, "big.crl", string(make([]byte, MaxCRLBytes+1)))
	if _, err := NewCRL(p); err == nil {
		t.Fatal("an oversized list was read")
	}
}
