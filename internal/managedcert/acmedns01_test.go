// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package managedcert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/gsoultan/gateon/internal/cloudflare"
)

// fakeDNS is a Cloudflare zone's DNS records API: what the issuer writes and
// deletes, and what the fake CA reads when it validates a challenge.
type fakeDNS struct {
	mu      sync.Mutex
	records map[string]cloudflare.DNSRecord
	created []cloudflare.DNSRecord
	next    int
}

func (f *fakeDNS) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method == http.MethodDelete {
		parts := strings.Split(r.URL.Path, "/")
		delete(f.records, parts[len(parts)-1])
		_, _ = w.Write([]byte(`{"success":true,"result":{}}`))
		return
	}
	var rec cloudflare.DNSRecord
	_ = json.NewDecoder(r.Body).Decode(&rec)
	f.next++
	rec.ID = fmt.Sprintf("rec%d", f.next)
	f.records[rec.ID] = rec
	f.created = append(f.created, rec)
	body, _ := json.Marshal(map[string]any{"success": true, "result": rec})
	_, _ = w.Write(body)
}

func (f *fakeDNS) txt(name string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.records {
		if r.Type == "TXT" && r.Name == name {
			out = append(out, r.Content)
		}
	}
	return out
}

// fakeACME is the part of RFC 8555 one DNS-01 order walks through. It does
// not verify signatures, but it does validate the challenge the way a CA
// does: by reading the TXT record from the zone at the moment it is asked.
type fakeACME struct {
	t       *testing.T
	srv     *httptest.Server
	dns     *fakeDNS
	want    func(token string) string // the TXT value a correct answer has
	caKey   *ecdsa.PrivateKey
	ca      *x509.Certificate
	life    time.Duration
	mu      sync.Mutex
	host    string
	valid   bool
	tried   bool
	certPEM []byte
	offer   string // the challenge type offered
}

func newFakeACME(t *testing.T, dns *fakeDNS) *fakeACME {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fake LE"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * 365 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	ca, _ := x509.ParseCertificate(der)
	f := &fakeACME{t: t, dns: dns, caKey: key, ca: ca, life: 90 * 24 * time.Hour, offer: "dns-01"}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeACME) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", fmt.Sprintf("n%d", time.Now().UnixNano()))
	u := f.srv.URL
	switch r.URL.Path {
	case "/dir":
		writeJSON(w, http.StatusOK, map[string]string{"newNonce": u + "/nonce", "newAccount": u + "/acct",
			"newOrder": u + "/order", "revokeCert": u + "/revoke", "keyChange": u + "/key"})
	case "/nonce":
		w.WriteHeader(http.StatusOK)
	case "/acct":
		w.Header().Set("Location", u+"/acct/1")
		writeJSON(w, http.StatusCreated, map[string]string{"status": "valid"})
	case "/order":
		var req struct{ Identifiers []struct{ Value string } }
		payload(r, &req)
		f.mu.Lock()
		f.host = req.Identifiers[0].Value
		f.mu.Unlock()
		w.Header().Set("Location", u+"/order/1")
		writeJSON(w, http.StatusCreated, f.order())
	case "/order/1":
		writeJSON(w, http.StatusOK, f.order())
	case "/authz/1":
		writeJSON(w, http.StatusOK, f.authz())
	case "/chal/1":
		f.validate()
		writeJSON(w, http.StatusOK, map[string]string{"type": f.offer, "url": u + "/chal/1", "token": "tok1", "status": "processing"})
	case "/finalize":
		f.finalize(r)
		w.Header().Set("Location", u+"/order/1")
		writeJSON(w, http.StatusOK, f.order())
	case "/cert":
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(f.certPEM)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeACME) validate() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tried = true
	for _, v := range f.dns.txt("_acme-challenge." + f.host) {
		if v == f.want("tok1") {
			f.valid = true
		}
	}
}

func (f *fakeACME) authz() map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	status := "pending"
	switch {
	case f.valid:
		status = "valid"
	case f.tried:
		status = "invalid"
	}
	return map[string]any{"status": status, "identifier": map[string]string{"type": "dns", "value": f.host},
		"challenges": []map[string]string{{"type": f.offer, "url": f.srv.URL + "/chal/1", "token": "tok1"}}}
}

func (f *fakeACME) order() map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	o := map[string]any{"status": "pending", "authorizations": []string{f.srv.URL + "/authz/1"},
		"finalize": f.srv.URL + "/finalize", "identifiers": []map[string]string{{"type": "dns", "value": f.host}}}
	switch {
	case f.certPEM != nil:
		o["status"], o["certificate"] = "valid", f.srv.URL+"/cert"
	case f.valid:
		o["status"] = "ready"
	}
	return o
}

func (f *fakeACME) finalize(r *http.Request) {
	var req struct{ CSR string }
	payload(r, &req)
	der, _ := base64.RawURLEncoding.DecodeString(req.CSR)
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || csr.CheckSignature() != nil {
		f.t.Errorf("bad CSR: %v", err)
		return
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), DNSNames: csr.DNSNames,
		NotBefore: now, NotAfter: now.Add(f.life), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leaf, _ := x509.CreateCertificate(rand.Reader, tmpl, f.ca, csr.PublicKey, f.caKey)
	f.mu.Lock()
	f.certPEM = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.ca.Raw})...)
	f.mu.Unlock()
}

func payload(r *http.Request, v any) {
	var jws struct{ Payload string }
	body, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(body, &jws)
	raw, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
	_ = json.Unmarshal(raw, v)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// dns01Env is an issuer wired to a fake zone and a fake CA.
func dns01Env(t *testing.T) (ACMEDNS01Issuer, *fakeDNS, *fakeACME) {
	t.Helper()
	dns := &fakeDNS{records: map[string]cloudflare.DNSRecord{}}
	cfSrv := httptest.NewServer(http.HandlerFunc(dns.serve))
	t.Cleanup(cfSrv.Close)
	target, _ := url.Parse(cfSrv.URL)
	cf := cloudflare.NewWithHTTPClient("tok", &http.Client{Transport: rewriteTo{target}})
	ca := newFakeACME(t, dns)
	acctKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	client := &acme.Client{Key: acctKey, DirectoryURL: ca.srv.URL + "/dir"}
	ca.want = func(token string) string { v, _ := client.DNS01ChallengeRecord(token); return v }
	iss := ACMEDNS01Issuer{
		Cloudflare: func() *cloudflare.Client { return cf },
		Account: func(context.Context) (ACMEAccount, error) {
			return ACMEAccount{Client: client, Email: "ops@example.com"}, nil
		},
		Propagated: func(context.Context, string, string) error { return nil },
	}
	return iss, dns, ca
}

// The certificate is obtained by answering the challenge in the zone, its
// renewal is read from its own lifetime, and the TXT record is gone after.
func TestDNS01ObtainsACertificateThroughTheZoneAndCleansUp(t *testing.T) {
	iss, dns, ca := dns01Env(t)
	ca.life = 45 * 24 * time.Hour // shorter than 90 days: renewal must follow it
	got, err := iss.Issue(context.Background(), Certificate{Hosts: []string{"app.example.com"}, ZoneID: "z1"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Issuer != IssuerACMEDNS01 || got.KeyPEM == "" {
		t.Fatalf("issuer %q, key %t", got.Issuer, got.KeyPEM != "")
	}
	block, _ := pem.Decode([]byte(got.CertPEM))
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.DNSNames[0] != "app.example.com" {
		t.Fatalf("leaf %v, %v", leaf, err)
	}
	if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("the key is %T, want ECDSA by default", leaf.PublicKey)
	}
	if strings.Count(got.CertPEM, "BEGIN CERTIFICATE") != 2 {
		t.Fatal("the chain does not include the issuer")
	}
	if want := leaf.NotAfter.Add(-leaf.NotAfter.Sub(leaf.NotBefore) / 3); !got.RenewAfter.Equal(want.UTC()) {
		t.Fatalf("renew after %v, want %v (a third of a 45-day life left)", got.RenewAfter, want)
	}
	if len(dns.created) != 1 || dns.created[0].Name != "_acme-challenge.app.example.com" || dns.created[0].Type != "TXT" {
		t.Fatalf("records written: %+v", dns.created)
	}
	if len(dns.records) != 0 {
		t.Fatalf("the challenge record was left behind: %+v", dns.records)
	}
}

// A failed validation still removes the record, and says so.
func TestDNS01FailureStillRemovesTheRecord(t *testing.T) {
	iss, dns, ca := dns01Env(t)
	ca.want = func(string) string { return "something else" }
	_, err := iss.Issue(context.Background(), Certificate{Hosts: []string{"app.example.com"}, ZoneID: "z1"})
	if err == nil || !strings.Contains(err.Error(), "could not validate app.example.com") {
		t.Fatalf("err = %v", err)
	}
	if len(dns.created) != 1 || len(dns.records) != 0 {
		t.Fatalf("created %d, left %d", len(dns.created), len(dns.records))
	}
}

// A CA that offers no DNS-01 challenge writes nothing in the zone.
func TestDNS01WithoutAChallengeWritesNothing(t *testing.T) {
	iss, dns, ca := dns01Env(t)
	ca.offer = "http-01"
	if _, err := iss.Issue(context.Background(), Certificate{Hosts: []string{"app.example.com"}, ZoneID: "z1"}); err == nil {
		t.Fatal("issued without a DNS-01 challenge")
	}
	if len(dns.created) != 0 {
		t.Fatalf("wrote %+v", dns.created)
	}
}

// Only a host that was asked for has a record written for it: an
// authorization for another name is refused before the zone is touched.
func TestDNS01RefusesAnAuthorizationForAnotherHost(t *testing.T) {
	iss, dns, ca := dns01Env(t)
	ca.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/order" {
			ca.serve(w, r)
			ca.mu.Lock()
			ca.host = "victim.example.com"
			ca.mu.Unlock()
			return
		}
		ca.serve(w, r)
	})
	_, err := iss.Issue(context.Background(), Certificate{Hosts: []string{"app.example.com"}, ZoneID: "z1"})
	if err == nil || !strings.Contains(err.Error(), "not requested") {
		t.Fatalf("err = %v", err)
	}
	if len(dns.created) != 0 {
		t.Fatalf("wrote %+v", dns.created)
	}
}

func TestDNS01NeedsTokenZoneAndAccount(t *testing.T) {
	iss, _, _ := dns01Env(t)
	want := Certificate{Hosts: []string{"app.example.com"}, ZoneID: "z1"}
	noToken := iss
	noToken.Cloudflare = func() *cloudflare.Client { return nil }
	if _, err := noToken.Issue(context.Background(), want); !errors.Is(err, cloudflare.ErrNoToken) {
		t.Fatalf("no token: %v", err)
	}
	noZone := want
	noZone.ZoneID = ""
	if _, err := iss.Issue(context.Background(), noZone); err == nil {
		t.Fatal("issued without a zone")
	}
	noAcct := iss
	noAcct.Account = AccountFrom(func() AccountSource { return nil })
	if _, err := noAcct.Issue(context.Background(), want); err == nil {
		t.Fatal("issued without an ACME account")
	}
}
