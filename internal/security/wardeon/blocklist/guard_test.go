// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package blocklist

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gsoultan/gateon/internal/config"
	"github.com/gsoultan/gateon/internal/security/mitigation"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

func TestProtectSparesWhomTheGatewayNeeds(t *testing.T) {
	mitigation.SetAllowlist(mitigation.ParseAllowlist("198.51.100.0/24"))
	t.Cleanup(func() { mitigation.SetAllowlist(nil) })
	// The configuration and not GATEON_TRUST_CLOUDFLARE_HEADERS: a process
	// reads that once, so whichever test asked first would decide for this one.
	trustCloudflare(t)
	needs := []dependency{
		{host: "192.0.2.10", what: "a backend"},
		{host: "2001:db8:1:2::10", what: "another backend"},
		{host: "", what: "nothing"},
		{host: "localhost", what: "a name"},
	}
	cases := map[string]string{
		"203.0.113.7":        "",
		"2001:db8:1:3::7":    "",
		"192.0.2.10":         "a backend",
		"2001:db8:1:2::10":   "another backend",
		"2001:db8:1:2::ffff": "another backend", // blocked with its /64
		"198.51.100.9":       "GATEON_MITIGATION_ALLOWLIST",
		"127.0.0.1":          "never blocks",
		"0.0.0.0":            "one computer",
		"255.255.255.255":    "one computer",
		"224.0.0.1":          "one computer",
		"ff02::1":            "one computer",
		"fe80::1":            "one computer",
		"104.16.0.1":         "a proxy in front",
	}
	for ip, want := range cases {
		got := protect(t.Context(), netip.MustParseAddr(ip), needs)
		if (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("protect(%s) = %q, want %q", ip, got, want)
		}
	}
}

// trustCloudflare has the gateway behind Cloudflare until t is over.
func trustCloudflare(t *testing.T) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "global.json")
	if err := os.WriteFile(path, []byte(`{"waf":{"trust_cloudflare_headers":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	config.NewGlobalRegistry(path)
	t.Cleanup(func() { config.NewGlobalRegistry(filepath.Join(t.TempDir(), "global.json")) })
}

func TestProtectSparesThisHost(t *testing.T) {
	all, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range all {
		ip, _ := netip.AddrFromSlice(a.(*net.IPNet).IP)
		ip = ip.Unmap()
		if why := protect(t.Context(), ip, nil); why == "" {
			t.Errorf("the hub may block %s, which is this host", ip)
		}
	}
}

func TestReadNameServers(t *testing.T) {
	text := "# nameserver 192.0.2.1\nsearch example\nnameserver 192.0.2.53\nnameserver\nnameserver fe80::1%eth0\n nameserver x\n"
	if got := readNameServers(strings.NewReader(text)); !slices.Equal(got, []string{"192.0.2.53", "fe80::1"}) {
		t.Errorf("name servers = %v", got)
	}
}

func TestHostOf(t *testing.T) {
	for target, want := range map[string]string{
		"http://192.0.2.1:8080/x":          "192.0.2.1",
		"https://[2001:db8::1]":            "2001:db8::1",
		"postgres://u:p@db.example:5432/g": "db.example",
		"192.0.2.1:22":                     "192.0.2.1",
		"[2001:db8::1]:22":                 "2001:db8::1",
		"app.internal":                     "app.internal",
		"/var/lib/gateon/gateon.db":        "",
		"":                                 "",
		"http://a b":                       "",
	} {
		if got := hostOf(target); got != want {
			t.Errorf("hostOf(%q) = %q, want %q", target, got, want)
		}
	}
}

type fixed struct{ *gateonv1.GlobalConfig }

func (f fixed) Get(context.Context) *gateonv1.GlobalConfig { return f.GlobalConfig }
func (fixed) Subscribe(config.ConfigChangeFunc)            {}

// Everybody the configuration names is on the list of whom the gateway needs.
func TestTheGatewayNeedsWhomItsConfigurationNames(t *testing.T) {
	l := &list{
		configs: fixed{&gateonv1.GlobalConfig{
			Wardeon: &gateonv1.WardeonConfig{Url: "https://198.51.100.1:7880"},
			Redis:   &gateonv1.RedisConfig{Enabled: true, Addr: "198.51.100.2:6379"},
			Auth:    &gateonv1.AuthConfig{DatabaseUrl: "postgres://gateon:secret@198.51.100.3:5432/gateon"},
			Audit:   &gateonv1.AuditConfig{DatabaseUrl: "postgres://gateon:secret@198.51.100.4/audit"},
		}},
		services: services{
			{Name: "shop", WeightedTargets: []*gateonv1.Target{{Url: "http://198.51.100.5:8080"}, {Url: "198.51.100.6:9000"}}},
			{Name: "found", DiscoveryUrl: "dns:198.51.100.7"},
		},
	}
	for ip, of := range map[string]string{
		"198.51.100.1": "the Wardeon hub",
		"198.51.100.2": "this gateway's Redis",
		"198.51.100.3": "a database",
		"198.51.100.4": "a database",
		"198.51.100.5": "the service shop",
		"198.51.100.6": "the service shop",
		"198.51.100.7": "the service found",
		"198.51.100.8": "",
	} {
		why := l.Protected(t.Context(), netip.MustParseAddr(ip))
		if (why == "") != (of == "") || !strings.Contains(why, of) {
			t.Errorf("%s: %q, want %q", ip, why, of)
		}
	}
}

func TestProtectSparesTheNameServers(t *testing.T) {
	before := resolvConf
	t.Cleanup(func() { resolvConf = before })
	resolvConf = filepath.Join(t.TempDir(), "resolv.conf")
	if why := protect(t.Context(), netip.MustParseAddr("203.0.113.53"), nil); why != "" {
		t.Errorf("with no such file: %q", why)
	}
	if err := os.WriteFile(resolvConf, []byte("search example.com\nnameserver 203.0.113.53\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if why := protect(t.Context(), netip.MustParseAddr("203.0.113.53"), nil); !strings.Contains(why, "name server") {
		t.Errorf("the name server: %q", why)
	}
}
