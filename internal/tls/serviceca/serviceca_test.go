// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package serviceca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)

func newAuthority(t *testing.T) *Authority {
	t.Helper()
	certPEM, keyPEM, err := NewAuthority(now)
	if err != nil {
		t.Fatal(err)
	}
	a, err := ParseAuthority(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func verify(t *testing.T, a *Authority, certPEM string, opts x509.VerifyOptions) error {
	t.Helper()
	c, err := ParseCert(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(a.Cert)
	opts.Roots, opts.CurrentTime = pool, now.Add(time.Hour)
	_, err = c.Verify(opts)
	return err
}

func TestTheCASignsOnlyLeaves(t *testing.T) {
	a := newAuthority(t)
	if !a.Cert.IsCA || a.Cert.MaxPathLen != 0 || !a.Cert.MaxPathLenZero {
		t.Fatalf("CA path length %d zero=%v", a.Cert.MaxPathLen, a.Cert.MaxPathLenZero)
	}
	if k, ok := a.Cert.PublicKey.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P384() {
		t.Fatalf("CA key %T", a.Cert.PublicKey)
	}
}

func TestAnInstanceCertificateServesItsAddressAndNothingElse(t *testing.T) {
	a := newAuthority(t)
	got, err := a.IssueInstance(now, []string{"10.0.0.12:8080", "api.internal"})
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(t, a, got.CertPEM, x509.VerifyOptions{DNSName: "10.0.0.12",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("serving its IP: %v", err)
	}
	if err := verify(t, a, got.CertPEM, x509.VerifyOptions{DNSName: "api.internal",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("serving its name: %v", err)
	}
	if err := verify(t, a, got.CertPEM, x509.VerifyOptions{DNSName: "10.0.0.13",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Fatal("served another instance's address")
	}
	// The property mutual TLS rests on: an instance's key cannot call
	// another instance as the gateway.
	if err := verify(t, a, got.CertPEM, x509.VerifyOptions{
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("an instance certificate was accepted as a client")
	}
	if !got.NotAfter.Equal(now.Add(InstanceLifetime)) || got.Fingerprint == "" || got.Serial.Sign() <= 0 {
		t.Fatalf("issued %+v", got)
	}
}

func TestTheGatewayCertificateIsAClientAndNotAServer(t *testing.T) {
	a := newAuthority(t)
	got, err := a.IssueClient(now)
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(t, a, got.CertPEM, x509.VerifyOptions{
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("as a client: %v", err)
	}
	if err := verify(t, a, got.CertPEM, x509.VerifyOptions{
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Fatal("the gateway's certificate was accepted as a server")
	}
	c, _ := ParseCert(got.CertPEM)
	if len(c.URIs) != 1 || c.URIs[0].String() != ClientURI {
		t.Fatalf("client URIs %v", c.URIs)
	}
}

func TestALeafNeverOutlivesTheCA(t *testing.T) {
	a := newAuthority(t)
	got, err := a.IssueInstance(a.Cert.NotAfter.Add(-time.Hour), []string{"10.0.0.12"})
	if err != nil {
		t.Fatal(err)
	}
	if got.NotAfter.After(a.Cert.NotAfter) {
		t.Fatalf("leaf %v outlives CA %v", got.NotAfter, a.Cert.NotAfter)
	}
}

func TestInstanceNamesAreChecked(t *testing.T) {
	a := newAuthority(t)
	for _, names := range [][]string{nil, {"bad name"}, {"-x.internal"}, {"a..b"},
		{"1", "2", "3", "4", "5", "6", "7", "8", "9"}} {
		if _, err := a.IssueInstance(now, names); err == nil {
			t.Errorf("%q was accepted", names)
		}
	}
	if _, err := a.IssueInstance(now, []string{"bad name"}); !errors.Is(err, ErrBadName) {
		t.Errorf("error %v", err)
	}
	if got, err := a.IssueInstance(now, []string{"[fd00::1]:9000"}); err != nil {
		t.Fatal(err)
	} else if c, _ := ParseCert(got.CertPEM); len(c.IPAddresses) != 1 || c.IPAddresses[0].String() != "fd00::1" {
		t.Fatalf("IPv6 SAN %v", c.IPAddresses)
	}
}

func TestTheRevocationListNamesWhatWasRevokedAndIsSignedByTheCA(t *testing.T) {
	a := newAuthority(t)
	got, _ := a.IssueInstance(now, []string{"10.0.0.12"})
	crlPEM, err := a.RevocationList(now, 3, []x509.RevocationListEntry{{SerialNumber: got.Serial, RevocationTime: now}})
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(crlPEM))
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := crl.CheckSignatureFrom(a.Cert); err != nil {
		t.Fatal(err)
	}
	if len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(got.Serial) != 0 ||
		crl.Number.Int64() != 3 || !crl.NextUpdate.After(now) {
		t.Fatalf("crl %+v", crl)
	}
}

func TestAKeyFromAnotherCAIsRefused(t *testing.T) {
	c1, _, _ := NewAuthority(now)
	_, k2, _ := NewAuthority(now)
	if _, err := ParseAuthority(c1, k2); err == nil {
		t.Fatal("a mismatched key was accepted")
	}
}
