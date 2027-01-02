// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package wardeon

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"unicode"

	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

const maxSenderBytes = 128

// Errors a save of the Wardeon settings is refused with. Each says what to
// change.
var (
	ErrURLRequired = errors.New("wardeon: enter the hub's URL, such as http://127.0.0.1:7880, " +
		"or turn export off")
	ErrURLScheme = errors.New("wardeon: the hub's URL must start with http:// or https://")
	ErrURLShape  = errors.New("wardeon: the hub's URL is a scheme, a host and an optional port and path; " +
		"credentials, a query and a fragment are not allowed there (put the token in its own field)")
	ErrTokenInClear = errors.New("wardeon: a token is sent only over https:// to a host other than this " +
		"one's loopback; use https://, or a loopback address for a hub on this host")
	ErrBlockNeedsToken = errors.New("wardeon: for the hub to block addresses here, enter as the token the key " +
		"it gave for this gateway; without one the hub does not know who asks")
	ErrSender = errors.New("wardeon: the sender name is at most 128 printable characters")
)

// Settings is one hub to send to. The zero value means export is off.
type Settings struct {
	URL    string
	Token  string
	Sender string
}

// SettingsFrom reads the configured hub from c. ok is false when export is
// off or not configured, which is also the answer for a nil c.
func SettingsFrom(c *gateonv1.WardeonConfig) (s Settings, ok bool) {
	if !c.GetEnabled() || strings.TrimSpace(c.GetUrl()) == "" {
		return Settings{}, false
	}
	sender := strings.TrimSpace(c.GetSender())
	if sender == "" {
		sender = DefaultSender()
	}
	return Settings{URL: strings.TrimSpace(c.GetUrl()), Token: c.GetToken(), Sender: sender}, true
}

// DefaultSender is the name the hub knows this gateway by when none is set.
func DefaultSender() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		return "gateon"
	}
	return "gateon@" + host
}

// Validate refuses settings the exporter could not use, or that would send
// the token where anyone on the path could read it. A disabled section with
// no URL is always valid; one with a URL must still be a URL, so a typo is
// found when it is entered rather than when export is turned on.
func Validate(c *gateonv1.WardeonConfig) error {
	raw := strings.TrimSpace(c.GetUrl())
	if raw == "" {
		if c.GetEnabled() {
			return ErrURLRequired
		}
		return validateSender(c.GetSender())
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrURLShape, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return ErrURLScheme
	}
	if u.Host == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return ErrURLShape
	}
	if c.GetToken() != "" && u.Scheme == "http" && !isLoopback(u.Hostname()) {
		return ErrTokenInClear
	}
	if c.GetMayBlock() && c.GetEnabled() && c.GetToken() == "" {
		return ErrBlockNeedsToken
	}
	return validateSender(c.GetSender())
}

func validateSender(s string) error {
	if len(s) > maxSenderBytes {
		return ErrSender
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return ErrSender
		}
	}
	return nil
}

// isLoopback reports whether host is this machine's loopback, by name or
// address. Only an address literal or "localhost" counts: a name that
// resolves to loopback today may not tomorrow.
func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
