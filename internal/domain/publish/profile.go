// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package publish

import (
	"strings"

	"github.com/gsoultan/gateon/internal/tls/builtinca"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// The shared middlewares a profile attaches. They are created once with
// these settings and reused by name afterwards, so ten published apps add
// four middlewares, not forty (ADR 0115, section 3).
var (
	mwWAF = &gateonv1.Middleware{Name: "publish-waf", Type: "waf",
		Config: map[string]string{"paranoia_level": "1"}}
	mwHeaders = &gateonv1.Middleware{Name: "publish-security-headers", Type: "headers",
		Config: map[string]string{
			"set_response_X-Content-Type-Options": "nosniff",
			"set_response_X-Frame-Options":        "SAMEORIGIN",
			"set_response_Referrer-Policy":        "strict-origin-when-cross-origin",
			"sts_seconds":                         "31536000",
		}}
	mwRateLimit = &gateonv1.Middleware{Name: "publish-ratelimit", Type: "ratelimit",
		Config: map[string]string{"requests_per_minute": "600", "burst": "100", "per_ip": "true", "storage": "local"}}
	mwCompress = &gateonv1.Middleware{Name: "publish-compress", Type: "compress", Config: map[string]string{}}
)

// profileMiddlewares lists p's middlewares, in the order they run.
func profileMiddlewares(p gateonv1.PublishProfile) []*gateonv1.Middleware {
	switch p {
	case gateonv1.PublishProfile_PUBLISH_PROFILE_API:
		return []*gateonv1.Middleware{mwWAF, mwRateLimit}
	case gateonv1.PublishProfile_PUBLISH_PROFILE_MINIMAL:
		return nil
	default:
		return []*gateonv1.Middleware{mwWAF, mwHeaders, mwRateLimit, mwCompress}
	}
}

// grpcWebMiddleware translates browsers' gRPC-Web for one host, allowing
// only the origins the operator named, never "*".
func grpcWebMiddleware(s *spec) *gateonv1.Middleware {
	return &gateonv1.Middleware{Name: "publish-grpcweb-" + strings.ReplaceAll(s.host, ".", "-"), Type: "grpcweb",
		Config: map[string]string{"allowed_origins": strings.Join(s.origins, ",")}}
}

// originPullAuthority is the client authority that verifies Cloudflare's
// origin-pull certificate, from the built-in CA (ADR 0086).
const originPullAuthorityID = "publish-cloudflare-origin-pull"

var originPullCA = builtinca.Prefix + "cloudflare-origin-pull-ca"

// pullCheck is what a published route checks the client for.
type pullCheck int

const (
	pullNone   pullCheck = iota // any client
	pullShared                  // Cloudflare's shared origin-pull certificate
	pullZone                    // the zone's own, signed by the gateway's origin-pull CA
)

// tlsOption is the shared TLS option for s: 1.3 only by default, 1.2 and
// 1.3 when asked, and, for a route only Cloudflare may reach, requiring an
// origin-pull client certificate. TLS 1.0 and 1.1 are never offered.
func tlsOption(s *spec) *gateonv1.TLSOption {
	check := pullNone
	switch {
	case s.zonePull:
		check = pullZone
	case s.restrict:
		check = pullShared
	}
	return publishOption(s.tlsPolicy == gateonv1.TlsVersionPolicy_TLS_VERSION_POLICY_TLS12_AND_13, check)
}

// publishOption is publishing's TLS option for a version policy and check.
// The name says both, so a route's option is reused by name.
func publishOption(tls12 bool, check pullCheck) *gateonv1.TLSOption {
	o := &gateonv1.TLSOption{Name: "publish-tls13", MinTlsVersion: "TLS1.3", MaxTlsVersion: "TLS1.3",
		AlpnProtocols: []string{"h2", "http/1.1"}}
	if tls12 {
		o.Name, o.MinTlsVersion = "publish-tls12", "TLS1.2"
	}
	switch check {
	case pullShared:
		o.Name += "-cloudflare-only"
		o.ClientAuthType = "RequireAndVerifyClientCert"
		o.ClientAuthorityIds = []string{originPullAuthorityID}
	case pullZone:
		o.Name += "-cloudflare-zone"
		o.ClientAuthType = "RequireAndVerifyClientCert"
		o.ClientAuthorityIds = []string{zoneAuthorityID}
	}
	return o
}
