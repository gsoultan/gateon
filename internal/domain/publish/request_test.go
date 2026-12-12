// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package publish

import (
	"errors"
	"testing"

	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

func TestNormalizeRefuses(t *testing.T) {
	cases := map[string]*gateonv1.PublishRequest{
		"no host":         {UpstreamUrl: "10.0.0.1:80"},
		"wildcard":        {Host: "*.example.com", UpstreamUrl: "10.0.0.1:80"},
		"ip host":         {Host: "203.0.113.4", UpstreamUrl: "10.0.0.1:80"},
		"bad label":       {Host: "-app.example.com", UpstreamUrl: "10.0.0.1:80"},
		"no upstream":     {Host: "app.example.com"},
		"no port":         {Host: "app.example.com", UpstreamUrl: "10.0.0.1"},
		"scheme mismatch": {Host: "app.example.com", UpstreamUrl: "https://10.0.0.1:443"},
		"credentials":     {Host: "app.example.com", UpstreamUrl: "http://u:p@10.0.0.1:80"},
		"protocol":        {Host: "app.example.com", UpstreamUrl: "10.0.0.1:80", UpstreamProtocol: "udp"},
		"policy":          {Host: "app.example.com", UpstreamUrl: "10.0.0.1:80", LoadBalancerPolicy: "random"},
		"path":            {Host: "app.example.com", UpstreamUrl: "10.0.0.1:80", PathPrefix: "/a`b"},
		"star origin": {Host: "app.example.com", UpstreamUrl: "10.0.0.1:80", UpstreamProtocol: "h2c",
			GrpcWebOrigins: []string{"*"}},
		"existing cert": {Host: "app.example.com", UpstreamUrl: "10.0.0.1:80",
			CertificateSource: gateonv1.CertificateSource_CERTIFICATE_SOURCE_EXISTING},
	}
	for name, req := range cases {
		if _, err := normalize(req); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestNormalizeDefaults(t *testing.T) {
	s, err := normalize(&gateonv1.PublishRequest{Host: "App.Example.com.", UpstreamTargets: []*gateonv1.Target{
		{Url: "10.0.0.12:8080"}, {Url: "http://10.0.0.13:8080", Weight: 3}}})
	if err != nil {
		t.Fatal(err)
	}
	if s.host != "app.example.com" || s.path != "/" || s.policy != "round_robin" || !s.proxied || !s.restrict ||
		s.keyType != "ecdsa-p256" || s.tlsPolicy != gateonv1.TlsVersionPolicy_TLS_VERSION_POLICY_TLS13_ONLY ||
		s.profile != gateonv1.PublishProfile_PUBLISH_PROFILE_WEB_APP || s.serviceNm != "app-example-com" {
		t.Fatalf("spec %+v", s)
	}
	if s.targets[0].GetUrl() != "http://10.0.0.12:8080" || s.targets[0].GetWeight() != 1 || s.targets[1].GetWeight() != 3 {
		t.Fatalf("targets %v", s.targets)
	}
}
