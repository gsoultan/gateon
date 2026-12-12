// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package cloudflare

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

const testToken = "secret-token-value"

func newTestClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c := New(testToken)
	c.baseURL = srv.URL
	return c
}

func TestCallSendsBearerToken(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+testToken {
			t.Errorf("Authorization = %q", got)
		}
		if r.URL.Path != "/user/tokens/verify" {
			t.Errorf("path = %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"success":true,"result":{"id":"t1","status":"active"}}`))
	})
	st, err := c.VerifyToken(context.Background(), "")
	if err != nil || !st.Active() {
		t.Fatalf("VerifyToken = %+v, %v", st, err)
	}
}

func TestVerifyAccountTokenUsesAccountPath(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/accounts/acc1/tokens/verify" {
			t.Errorf("path = %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"success":true,"result":{"id":"t1","status":"active"}}`))
	})
	if _, err := c.VerifyToken(context.Background(), "acc1"); err != nil {
		t.Fatal(err)
	}
}

func TestAPIErrorCarriesCloudflareMessageNotToken(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`))
	})
	_, err := c.VerifyToken(context.Background(), "")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Code != 10000 || apiErr.Status != http.StatusForbidden {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), testToken) {
		t.Fatal("error text contains the token")
	}
}

func TestRateLimited(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	})
	if _, err := c.VerifyToken(context.Background(), ""); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("err = %v", err)
	}
}

func TestResponseIsCapped(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"success":true,"result":"` + strings.Repeat("a", maxResponseBytes) + `"}`))
	})
	_, err := c.VerifyToken(context.Background(), "")
	if err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Fatalf("err = %v", err)
	}
}

func TestNoTokenMakesNoRequest(t *testing.T) {
	called := false
	c := newTestClient(t, func(http.ResponseWriter, *http.Request) { called = true })
	c.token = ""
	if _, err := c.VerifyToken(context.Background(), ""); !errors.Is(err, ErrNoToken) {
		t.Fatalf("err = %v", err)
	}
	if called {
		t.Fatal("a request was sent without a token")
	}
}

func TestFindZoneForHostWalksParents(t *testing.T) {
	var asked []string
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		asked = append(asked, name)
		if name == "example.com" {
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"z1","name":"example.com","status":"active","type":"partial"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
	})
	z, ok, err := c.FindZoneForHost(context.Background(), "App.EU.example.com.")
	if err != nil || !ok || z.ID != "z1" || !z.Active() {
		t.Fatalf("zone = %+v, %v, %v", z, ok, err)
	}
	want := []string{"app.eu.example.com", "eu.example.com", "example.com"}
	if !slices.Equal(asked, want) {
		t.Fatalf("asked %v, want %v", asked, want)
	}
}

func TestCandidates(t *testing.T) {
	cases := map[string][]string{
		"example.com":             {"example.com"},
		"*.example.com":           {"example.com"},
		"app.example.co.uk":       {"app.example.co.uk", "example.co.uk"},
		"com":                     nil,
		"co.uk":                   nil,
		"a..example.com":          nil,
		"a.b.c.d.e.f.example.com": {"a.b.c.d.e.f.example.com", "b.c.d.e.f.example.com", "c.d.e.f.example.com", "d.e.f.example.com", "e.f.example.com", "f.example.com"},
	}
	for host, want := range cases {
		if got := Candidates(host); !slices.Equal(got, want) {
			t.Errorf("Candidates(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestCreateOriginCertValidatesBeforeCalling(t *testing.T) {
	called := false
	c := newTestClient(t, func(http.ResponseWriter, *http.Request) { called = true })
	bad := []OriginCertRequest{
		{Hostnames: []string{"a.example.com"}, RequestType: OriginECC, ValidityDays: 365},
		{CSR: "x", RequestType: OriginECC, ValidityDays: 365},
		{CSR: "x", Hostnames: []string{"a"}, RequestType: "keyless", ValidityDays: 365},
		{CSR: "x", Hostnames: []string{"a"}, RequestType: OriginECC, ValidityDays: 400},
	}
	for _, r := range bad {
		if _, err := c.CreateOriginCert(context.Background(), r); err == nil {
			t.Errorf("%+v: no error", r)
		}
	}
	if called {
		t.Fatal("an invalid request reached Cloudflare")
	}
}

func TestCreateOriginCert(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/certificates" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"success":true,"result":{"id":"c1","certificate":"PEM","hostnames":["a.example.com"],"expires_on":"2027-12-12 00:00:00 +0000 UTC","request_type":"origin-ecc"}}`))
	})
	cert, err := c.CreateOriginCert(context.Background(), OriginCertRequest{
		CSR: "csr", Hostnames: []string{"a.example.com"}, RequestType: OriginECC, ValidityDays: 365,
	})
	if err != nil || cert.ID != "c1" || cert.Certificate != "PEM" {
		t.Fatalf("cert = %+v, %v", cert, err)
	}
}

func TestFindDNSRecordsKeepsAddressRecordsOnly(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"1","type":"A","name":"a.example.com"},{"id":"2","type":"TXT","name":"a.example.com"},{"id":"3","type":"CNAME","name":"a.example.com"}]}`))
	})
	recs, err := c.FindDNSRecords(context.Background(), "z1", "a.example.com")
	if err != nil || len(recs) != 2 || recs[0].ID != "1" || recs[1].ID != "3" {
		t.Fatalf("recs = %+v, %v", recs, err)
	}
}
