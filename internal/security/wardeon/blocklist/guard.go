// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package blocklist

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gsoultan/gateon/internal/config"
	"github.com/gsoultan/gateon/internal/request"
	"github.com/gsoultan/gateon/internal/security/mitigation"
	"github.com/gsoultan/gateon/internal/telemetry/repid"
)

const (
	// lookupTimeout bounds the look for the addresses of all names the
	// gateway depends on. What was not found by then is not protected: a name
	// server that is down must not keep an attacker in.
	lookupTimeout = 3 * time.Second
	// maxDependencies is the most of them that are looked up.
	maxDependencies = 256
	maxResolvConf   = 64 << 10
)

// resolvConf names the host's name servers; a variable so a test can have
// its own.
var resolvConf = "/etc/resolv.conf"

// dependency is somebody the gateway could not work without.
type dependency struct {
	host string // a name or an address, without a port
	what string // in words that follow "it is the address of"
}

// protect says why ip must not be blocked because the hub asks for it, or
// nothing (ADR 0117). A block also drops what comes from the address in the
// kernel, so an answer of a backend or a name server is lost with it, and one
// of a proxy in front is everybody behind it. An operator here may still block
// any of them by hand.
//
// An IPv6 block covers its /64, so an address in the same one counts too.
func protect(ctx context.Context, ip netip.Addr, needs []dependency) string {
	switch {
	case !ip.IsValid(), ip.IsUnspecified(), ip.IsMulticast(), ip.IsLinkLocalUnicast(), ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return "that is not the address of one computer that could be blocked"
	case mitigation.ExemptFromEnforcement(ip.String()):
		return "this gateway never blocks that address: it is its own or on GATEON_MITIGATION_ALLOWLIST"
	case request.IsTrusted(ip.String(), config.EffectiveTrustCloudflare()):
		return "it is the address of a proxy in front of this gateway, and everybody behind that would be blocked"
	}
	key := repid.AddressKey(ip.String())
	if isOwn(key) {
		return "it is an address of the gateway's own host"
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	for _, n := range nameServers() {
		if repid.AddressKey(n) == key {
			return "it is the address of a name server this gateway uses"
		}
	}
	for _, d := range needs[:min(len(needs), maxDependencies)] {
		for _, a := range addressesOf(ctx, d.host) {
			if repid.AddressKey(a) == key {
				return "it is the address of " + d.what
			}
		}
	}
	return ""
}

// hostOf is the host in target, which is a URL or a host and port; empty when
// it is neither, such as the path of a file.
func hostOf(target string) string {
	if strings.Contains(target, "://") {
		u, err := url.Parse(target)
		if err != nil {
			return ""
		}
		return u.Hostname()
	}
	if strings.ContainsRune(target, '/') {
		return ""
	}
	if host, _, err := net.SplitHostPort(target); err == nil {
		return host
	}
	return strings.Trim(target, "[]")
}

func addressesOf(ctx context.Context, host string) []string {
	if host == "" {
		return nil
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return []string{a.Unmap().String()}
	}
	found, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil
	}
	all := make([]string, 0, len(found))
	for _, a := range found {
		all = append(all, a.Unmap().String())
	}
	return all
}

func isOwn(key string) bool {
	own, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range own {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if ip, ok := netip.AddrFromSlice(n.IP); ok && repid.AddressKey(ip.Unmap().String()) == key {
			return true
		}
	}
	return false
}

// nameServers are those of this host. None where there is no such file.
func nameServers() []string {
	f, err := os.Open(resolvConf)
	if err != nil {
		return nil
	}
	defer f.Close()
	return readNameServers(io.LimitReader(f, maxResolvConf))
}

func readNameServers(r io.Reader) []string {
	var all []string
	lines := bufio.NewScanner(r)
	for lines.Scan() {
		words := strings.Fields(lines.Text())
		if len(words) < 2 || words[0] != "nameserver" {
			continue
		}
		if a, err := netip.ParseAddr(words[1]); err == nil {
			all = append(all, a.Unmap().WithZone("").String())
		}
	}
	return all
}
