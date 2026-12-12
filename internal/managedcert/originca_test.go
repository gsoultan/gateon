// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package managedcert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gsoultan/gateon/internal/cloudflare"
)

// fakeOriginCA signs each CSR it is sent with its own CA, for validity days,
// and remembers what it was asked.
type fakeOriginCA struct {
	t       *testing.T
	caKey   *ecdsa.PrivateKey
	ca      *x509.Certificate
	asked   cloudflare.OriginCertRequest
	revoked []string
}

func newFakeOriginCA(t *testing.T) (*fakeOriginCA, func() *cloudflare.Client) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fake Origin CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	ca, _ := x509.ParseCertificate(der)
	f := &fakeOriginCA{t: t, caKey: key, ca: ca}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	target, _ := url.Parse(srv.URL)
	hc := &http.Client{Transport: rewriteTo{target}}
	return f, func() *cloudflare.Client { return cloudflare.NewWithHTTPClient("tok", hc) }
}

type rewriteTo struct{ target *url.URL }

func (rw rewriteTo) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL.Scheme, r.URL.Host = rw.target.Scheme, rw.target.Host
	return http.DefaultTransport.RoundTrip(r)
}

func (f *fakeOriginCA) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		f.revoked = append(f.revoked, filepath.Base(r.URL.Path))
		_, _ = w.Write([]byte(`{"success":true,"result":{}}`))
		return
	}
	_ = json.NewDecoder(r.Body).Decode(&f.asked)
	block, _ := pem.Decode([]byte(f.asked.CSR))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		f.t.Errorf("bad CSR: %v", err)
		return
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), DNSNames: csr.DNSNames,
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Duration(f.asked.ValidityDays) * 24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, f.ca, csr.PublicKey, f.caKey)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	body, _ := json.Marshal(map[string]any{"success": true, "result": map[string]any{
		"id": "cf-" + tmpl.SerialNumber.String(), "certificate": certPEM, "hostnames": csr.DNSNames}})
	_, _ = w.Write(body)
}

func TestOriginCAIssuesAnECDSACertificateForAYear(t *testing.T) {
	f, cf := newFakeOriginCA(t)
	got, err := OriginCAIssuer{Cloudflare: cf}.Issue(context.Background(),
		Certificate{Hosts: []string{"app.example.com"}, ZoneID: "z1"})
	if err != nil {
		t.Fatal(err)
	}
	if f.asked.RequestType != cloudflare.OriginECC || f.asked.ValidityDays != 365 ||
		!slices.Equal(f.asked.Hostnames, []string{"app.example.com"}) {
		t.Fatalf("asked %+v", f.asked)
	}
	pair, err := tls.X509KeyPair([]byte(got.CertPEM), []byte(got.KeyPEM))
	if err != nil {
		t.Fatalf("issued certificate and key do not match: %v", err)
	}
	if _, ok := pair.PrivateKey.(*ecdsa.PrivateKey); !ok {
		t.Fatalf("key is %T, want ECDSA", pair.PrivateKey)
	}
	if left := time.Until(got.NotAfter); left < 364*24*time.Hour || left > 366*24*time.Hour {
		t.Fatalf("NotAfter in %v", left)
	}
	if d := got.NotAfter.Sub(got.RenewAfter); d != renewBefore {
		t.Fatalf("renews %v before expiry", d)
	}
	if got.Issuer != IssuerCloudflareOriginCA || got.ProviderCertID == "" || got.ZoneID != "z1" {
		t.Fatalf("got %+v", got)
	}
}

func TestOriginCARSAIsAnExplicitChoice(t *testing.T) {
	f, cf := newFakeOriginCA(t)
	got, err := OriginCAIssuer{Cloudflare: cf}.Issue(context.Background(),
		Certificate{Hosts: []string{"app.example.com"}, KeyType: KeyRSA2048})
	if err != nil {
		t.Fatal(err)
	}
	pair, _ := tls.X509KeyPair([]byte(got.CertPEM), []byte(got.KeyPEM))
	if _, ok := pair.PrivateKey.(*rsa.PrivateKey); !ok || f.asked.RequestType != cloudflare.OriginRSA {
		t.Fatalf("key %T, request type %q", pair.PrivateKey, f.asked.RequestType)
	}
}

func TestOriginCAWithoutTokenFails(t *testing.T) {
	_, err := OriginCAIssuer{Cloudflare: func() *cloudflare.Client { return nil }}.Issue(context.Background(),
		Certificate{Hosts: []string{"app.example.com"}})
	if !errors.Is(err, cloudflare.ErrNoToken) {
		t.Fatalf("err = %v", err)
	}
}

func TestWriteFilesIsPrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "managed")
	f, err := WriteFiles(dir, Certificate{ID: "c1", CertPEM: "CERT", KeyPEM: "KEY"})
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{dir: 0o700, f.CertPath: 0o600, f.KeyPath: 0o600} {
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != want {
			t.Errorf("%s: %v, %v; want %v", path, st.Mode().Perm(), err, want)
		}
	}
	if b, _ := os.ReadFile(f.KeyPath); string(b) != "KEY" {
		t.Fatalf("key file holds %q", b)
	}
}
