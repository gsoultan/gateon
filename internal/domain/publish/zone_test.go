// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package publish

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gsoultan/gateon/internal/cloudflare"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// fakeCloudflare serves the zone, settings and DNS endpoints from canned
// JSON keyed by path, and routes the client's fixed base URL to itself.
func fakeCloudflare(t *testing.T, answers map[string]string) func() *cloudflare.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/client/v4")
		if n := r.URL.Query().Get("name"); n != "" {
			key += "?" + n
		}
		body, ok := answers[key]
		if !ok {
			body = `{"success":true,"result":[]}`
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	target, _ := url.Parse(srv.URL)
	hc := &http.Client{Transport: rewrite{target: target}}
	return func() *cloudflare.Client { return cloudflare.NewWithHTTPClient("tok", hc) }
}

type rewrite struct{ target *url.URL }

func (rw rewrite) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL.Scheme, r.URL.Host = rw.target.Scheme, rw.target.Host
	return http.DefaultTransport.RoundTrip(r)
}

func nsAnswer(hosts ...string) func(context.Context, string) ([]*net.NS, error) {
	return func(context.Context, string) ([]*net.NS, error) {
		out := make([]*net.NS, 0, len(hosts))
		for _, h := range hosts {
			out = append(out, &net.NS{Host: h})
		}
		return out, nil
	}
}

func TestDetectFindsZoneThroughAPI(t *testing.T) {
	d := ZoneDetector{
		Cloudflare: fakeCloudflare(t, map[string]string{
			"/zones?example.com":                    `{"success":true,"result":[{"id":"z1","name":"example.com","status":"active","type":"partial"}]}`,
			"/zones/z1/settings/ssl":                `{"success":true,"result":{"value":"strict"}}`,
			"/zones/z1/dns_records?app.example.com": `{"success":true,"result":[{"id":"r1","type":"A","name":"app.example.com","content":"203.0.113.4","proxied":true}]}`,
		}),
		LookupNS: func(context.Context, string) ([]*net.NS, error) {
			t.Fatal("nameservers asked although the API answered")
			return nil, nil
		},
	}
	det := d.Detect(context.Background(), "App.Example.com.")
	if det.GetProvider() != gateonv1.DnsProvider_DNS_PROVIDER_CLOUDFLARE || det.GetZoneId() != "z1" ||
		det.GetZoneType() != "partial" || det.GetSslMode() != "strict" ||
		!det.GetRecordExists() || !det.GetRecordProxied() || det.GetRecordContent() != "203.0.113.4" {
		t.Fatalf("det = %v", det)
	}
}

func TestDetectTreatsPendingZoneAsNotMoved(t *testing.T) {
	d := ZoneDetector{
		Cloudflare: fakeCloudflare(t, map[string]string{
			"/zones?example.com": `{"success":true,"result":[{"id":"z1","name":"example.com","status":"pending","type":"full"}]}`,
		}),
		LookupNS: nsAnswer("ns1.registrar.example.", "ns2.registrar.example."),
	}
	det := d.Detect(context.Background(), "app.example.com")
	if det.GetProvider() != gateonv1.DnsProvider_DNS_PROVIDER_OTHER || det.GetZoneId() != "" ||
		!strings.Contains(det.GetEvidence(), "pending") {
		t.Fatalf("det = %v", det)
	}
}

func TestDetectByNameserversCannotAct(t *testing.T) {
	d := ZoneDetector{LookupNS: nsAnswer("ada.ns.cloudflare.com.", "bob.ns.cloudflare.com.")}
	det := d.Detect(context.Background(), "app.example.com")
	if det.GetProvider() != gateonv1.DnsProvider_DNS_PROVIDER_CLOUDFLARE || det.GetZoneId() != "" ||
		len(det.GetNameServers()) != 2 || !strings.Contains(det.GetEvidence(), "No Cloudflare API token") {
		t.Fatalf("det = %v", det)
	}
}

func TestDetectMixedNameserversAreNotCloudflare(t *testing.T) {
	d := ZoneDetector{LookupNS: nsAnswer("ada.ns.cloudflare.com.", "ns1.other.example.")}
	if det := d.Detect(context.Background(), "app.example.com"); det.GetProvider() != gateonv1.DnsProvider_DNS_PROVIDER_OTHER {
		t.Fatalf("det = %v", det)
	}
}

func TestDetectLooksUpTheRegistrableDomain(t *testing.T) {
	var asked string
	d := ZoneDetector{LookupNS: func(_ context.Context, name string) ([]*net.NS, error) {
		asked = name
		return nil, errors.New("no answer")
	}}
	det := d.Detect(context.Background(), "a.b.example.co.uk")
	if asked != "example.co.uk" || det.GetProvider() != gateonv1.DnsProvider_DNS_PROVIDER_UNKNOWN {
		t.Fatalf("asked %q, det = %v", asked, det)
	}
}

func TestDetectRefusesNonPublicHost(t *testing.T) {
	d := ZoneDetector{LookupNS: func(context.Context, string) ([]*net.NS, error) { t.Fatal("looked up"); return nil, nil }}
	for _, h := range []string{"localhost", "co.uk", "10.0.0.1"} {
		if det := d.Detect(context.Background(), h); det.GetProvider() != gateonv1.DnsProvider_DNS_PROVIDER_UNKNOWN {
			t.Errorf("%s: det = %v", h, det)
		}
	}
}
