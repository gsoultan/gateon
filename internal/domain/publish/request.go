// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package publish

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/gsoultan/gateon/internal/cloudflare"
	"github.com/gsoultan/gateon/internal/managedcert"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// ErrInvalidRequest is a request the gateway cannot publish as written.
// Transports answer it as InvalidArgument.
var ErrInvalidRequest = errors.New("invalid publish request")

// Bounds on what one request may carry.
const (
	maxTargets     = 64
	maxOrigins     = 16
	maxEntrypoints = 16
	maxHostLength  = 253
	maxPathLength  = 512
)

// lbPolicies are the balancers publish offers; validate.go accepts them all.
var lbPolicies = map[string]bool{"round_robin": true, "least_conn": true, "weighted_round_robin": true, "intelligent": true}

// protocols maps the request's upstream protocol to the target scheme and
// whether the service speaks gRPC.
var protocols = map[string]struct {
	scheme string
	grpc   bool
}{"http": {"http", false}, "https": {"https", false}, "h2c": {"h2c", true}, "h2": {"h2", true}}

// spec is a request checked and filled with its defaults.
type spec struct {
	req       *gateonv1.PublishRequest
	host      string
	path      string
	profile   gateonv1.PublishProfile
	protocol  string
	grpc      bool
	targets   []*gateonv1.Target
	policy    string
	tlsPolicy gateonv1.TlsVersionPolicy
	keyType   string
	source    gateonv1.CertificateSource
	proxied   bool
	restrict  bool
	// zonePull: restrict with the zone's own origin-pull certificate rather
	// than Cloudflare's shared one (ADR 0115, phase 3). Decided at planning.
	zonePull  bool
	grpcWeb   bool
	origins   []string
	serviceNm string
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidRequest, fmt.Sprintf(format, args...))
}

// normalize checks req and fills its defaults. It refuses rather than
// guesses: a request it cannot carry out as written is an error.
func normalize(req *gateonv1.PublishRequest) (*spec, error) {
	if req == nil {
		return nil, invalid("a request is required")
	}
	s := &spec{req: req, proxied: !req.GetDnsOnly()}
	steps := []func(*spec) error{normalizeHost, normalizePath, normalizeUpstream, normalizeChoices, normalizeGRPC}
	for _, step := range steps {
		if err := step(s); err != nil {
			return nil, err
		}
	}
	s.restrict = s.proxied && !req.GetAllowAnySource()
	return s, nil
}

func normalizeHost(s *spec) error {
	h := cloudflare.NormalizeHost(s.req.GetHost())
	switch {
	case h == "":
		return invalid("a host is required")
	case strings.Contains(s.req.GetHost(), "*"):
		return invalid("a wildcard host cannot be published; name the host, e.g. app.example.com")
	case len(h) > maxHostLength || net.ParseIP(h) != nil || !validHostname(h):
		return invalid("%q is not a host name", s.req.GetHost())
	case len(cloudflare.Candidates(h)) == 0:
		return invalid("%q is not a public host name", h)
	}
	s.host = h
	return nil
}

func validHostname(h string) bool {
	for label := range strings.SplitSeq(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func normalizePath(s *spec) error {
	p := strings.TrimSpace(s.req.GetPathPrefix())
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") || len(p) > maxPathLength || strings.ContainsAny(p, "`\"' \t\r\n?#") {
		return invalid("path prefix %q must start with / and contain no spaces, quotes, ? or #", p)
	}
	s.path = p
	return nil
}

func normalizeUpstream(s *spec) error {
	s.protocol = strings.ToLower(strings.TrimSpace(s.req.GetUpstreamProtocol()))
	if s.protocol == "" {
		s.protocol = "http"
	}
	p, ok := protocols[s.protocol]
	if !ok {
		return invalid("upstream protocol %q is not http, https, h2c or h2", s.protocol)
	}
	s.grpc = p.grpc
	if s.req.GetExistingServiceId() != "" || s.req.GetDiscoveryUrl() != "" {
		return nil
	}
	in := s.req.GetUpstreamTargets()
	if len(in) == 0 && s.req.GetUpstreamUrl() != "" {
		in = []*gateonv1.Target{{Url: s.req.GetUpstreamUrl(), Weight: 1}}
	}
	if len(in) == 0 {
		return invalid("an upstream is required: an address, several instances, a registry or an existing service")
	}
	if len(in) > maxTargets {
		return invalid("at most %d instances can be published at once", maxTargets)
	}
	for _, t := range in {
		target, err := normalizeTarget(t, p.scheme)
		if err != nil {
			return err
		}
		s.targets = append(s.targets, target)
	}
	return nil
}

// normalizeTarget gives a bare "10.0.0.12:8080" the protocol's scheme and
// refuses a URL whose scheme says another protocol.
func normalizeTarget(t *gateonv1.Target, scheme string) (*gateonv1.Target, error) {
	raw := strings.TrimSpace(t.GetUrl())
	if !strings.Contains(raw, "://") {
		raw = scheme + "://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Port() == "" || (u.Path != "" && u.Path != "/") || u.User != nil {
		return nil, invalid("instance %q must be an address and port, e.g. 10.0.0.12:8080", t.GetUrl())
	}
	if u.Scheme != scheme {
		return nil, invalid("instance %q uses %s, but the protocol is %s", t.GetUrl(), u.Scheme, scheme)
	}
	weight := t.GetWeight()
	if weight <= 0 {
		weight = 1
	}
	return &gateonv1.Target{Url: scheme + "://" + u.Host, Weight: weight, Protocol: scheme}, nil
}

func normalizeChoices(s *spec) error {
	s.policy = strings.TrimSpace(s.req.GetLoadBalancerPolicy())
	if s.policy == "" {
		s.policy = "round_robin"
	}
	if !lbPolicies[s.policy] {
		return invalid("load balancing %q is not round_robin, least_conn, weighted_round_robin or intelligent", s.policy)
	}
	s.profile = s.req.GetProfile()
	if s.profile == gateonv1.PublishProfile_PUBLISH_PROFILE_UNSPECIFIED {
		s.profile = gateonv1.PublishProfile_PUBLISH_PROFILE_WEB_APP
	}
	s.tlsPolicy = s.req.GetTlsVersions()
	if s.tlsPolicy == gateonv1.TlsVersionPolicy_TLS_VERSION_POLICY_UNSPECIFIED {
		s.tlsPolicy = gateonv1.TlsVersionPolicy_TLS_VERSION_POLICY_TLS13_ONLY
	}
	s.keyType = keyTypeOf(s.req.GetKeyType())
	s.source = s.req.GetCertificateSource()
	if s.source == gateonv1.CertificateSource_CERTIFICATE_SOURCE_UNSPECIFIED {
		s.source = gateonv1.CertificateSource_CERTIFICATE_SOURCE_AUTO
	}
	if s.source == gateonv1.CertificateSource_CERTIFICATE_SOURCE_EXISTING && s.req.GetExistingCertificateId() == "" {
		return invalid("an existing certificate must be chosen")
	}
	if len(s.req.GetEntrypointIds()) > maxEntrypoints {
		return invalid("at most %d listeners can be chosen", maxEntrypoints)
	}
	s.serviceNm = strings.TrimSpace(s.req.GetServiceName())
	if s.serviceNm == "" {
		s.serviceNm = strings.ReplaceAll(s.host, ".", "-")
	}
	return nil
}

func normalizeGRPC(s *spec) error {
	s.grpcWeb = s.grpc && !s.req.GetGrpcWebDisabled()
	if !s.grpcWeb {
		return nil
	}
	if len(s.req.GetGrpcWebOrigins()) > maxOrigins {
		return invalid("at most %d browser origins can be allowed", maxOrigins)
	}
	s.origins = []string{"https://" + s.host}
	for _, o := range s.req.GetGrpcWebOrigins() {
		u, err := url.Parse(strings.TrimSpace(o))
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Path != "" || strings.Contains(o, "*") {
			return invalid("browser origin %q must be a scheme and host, e.g. https://www.example.com; * is not allowed", o)
		}
		s.origins = append(s.origins, u.Scheme+"://"+u.Host)
	}
	return nil
}

func keyTypeOf(k gateonv1.CertificateKeyType) string {
	if k == gateonv1.CertificateKeyType_CERTIFICATE_KEY_TYPE_RSA_2048 {
		return managedcert.KeyRSA2048
	}
	return "ecdsa-p256"
}
