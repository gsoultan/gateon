// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package managedcert

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/gsoultan/gateon/internal/cloudflare"
)

// Bounds on one DNS-01 order. The whole issue runs inside the caller's
// deadline (a publish, or renewTimeout); these keep one slow step from
// spending all of it.
const (
	// propagationWait is the longest the issuer waits to see its TXT record
	// before asking the CA to look. Seeing it is best effort: the CA queries
	// the zone's own nameservers, which Cloudflare updates within seconds.
	propagationWait = 60 * time.Second
	propagationPoll = 2 * time.Second
	// cleanupTimeout bounds removing a challenge record after the order, on a
	// context of its own, so a cancelled order still removes its record.
	cleanupTimeout = 15 * time.Second
	// challengeTTL is the TXT record's TTL in seconds, Cloudflare's minimum.
	challengeTTL = 60
	// maxAuthorizations bounds the authorizations one order may ask for:
	// a managed certificate names one host, and an order the CA answers
	// with more is refused rather than walked.
	maxAuthorizations = 4
)

// ACMEAccount is the ACME client, with the account key set, and the
// account's contact address.
type ACMEAccount struct {
	Client *acme.Client
	Email  string
}

// ACMEDNS01Issuer obtains Let's Encrypt certificates over DNS-01, writing the
// _acme-challenge TXT record through Cloudflare (ADR 0115). It needs no
// inbound port, so a host whose record is DNS-only gets a publicly trusted
// certificate without port 80 reaching the gateway. The key is generated
// here; the CA sees only the CSR.
type ACMEDNS01Issuer struct {
	// Cloudflare returns a client for the saved token, or nil when none is
	// saved.
	Cloudflare func() *cloudflare.Client
	// Account returns the ACME account the gateway shares with its HTTP-01
	// certificates, so one account is registered, not one per certificate.
	Account func(ctx context.Context) (ACMEAccount, error)
	// Propagated waits until name has a TXT record value. Nil waits through
	// the public resolver, for at most propagationWait.
	Propagated func(ctx context.Context, name, value string) error
}

// AccountSource hands out the gateway's ACME account: the TLS manager, whose
// autocert cache holds the account key.
type AccountSource interface {
	ACMEClient(ctx context.Context) (*acme.Client, string, error)
}

// AccountFrom adapts src to ACMEDNS01Issuer.Account. src returning nil means
// TLS is not running yet.
func AccountFrom(src func() AccountSource) func(context.Context) (ACMEAccount, error) {
	return func(ctx context.Context) (ACMEAccount, error) {
		m := src()
		if m == nil {
			return ACMEAccount{}, errNoAccount
		}
		c, email, err := m.ACMEClient(ctx)
		return ACMEAccount{Client: c, Email: email}, err
	}
}

// errNoAccount is returned when the issuer was built without an account.
var errNoAccount = errors.New("let's encrypt: no ACME account is configured")

// Issue obtains a certificate for want's hosts, in want's zone, and reads
// its renewal time from the certificate: at one third of its lifetime left,
// because Let's Encrypt is shortening lifetimes and 90 days is not assumed.
func (o ACMEDNS01Issuer) Issue(ctx context.Context, want Certificate) (Certificate, error) {
	cf := o.client()
	if cf == nil {
		return Certificate{}, cloudflare.ErrNoToken
	}
	if len(want.Hosts) == 0 {
		return Certificate{}, errors.New("a certificate needs at least one host")
	}
	if want.ZoneID == "" {
		return Certificate{}, errors.New("let's encrypt over DNS-01 needs the host's Cloudflare zone")
	}
	if o.Account == nil {
		return Certificate{}, errNoAccount
	}
	acct, err := o.Account(ctx)
	if err != nil {
		return Certificate{}, fmt.Errorf("let's encrypt account: %w", err)
	}
	if err := register(ctx, acct); err != nil {
		return Certificate{}, err
	}
	key, keyPEM, err := newKey(want.KeyType)
	if err != nil {
		return Certificate{}, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: want.Hosts[0]}, DNSNames: want.Hosts,
	}, key)
	if err != nil {
		return Certificate{}, fmt.Errorf("create CSR: %w", err)
	}
	chain, err := o.order(ctx, acct.Client, cf, want, csr)
	if err != nil {
		return Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return Certificate{}, fmt.Errorf("parse issued certificate: %w", err)
	}
	var out strings.Builder
	for _, der := range chain {
		_ = pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	want.Issuer, want.ProviderCertID = IssuerACMEDNS01, ""
	want.CertPEM, want.KeyPEM = out.String(), keyPEM
	want.NotAfter, want.RenewAfter = leaf.NotAfter.UTC(), leaf.NotAfter.Add(-life/3).UTC()
	return want, nil
}

func (o ACMEDNS01Issuer) client() *cloudflare.Client {
	if o.Cloudflare == nil {
		return nil
	}
	return o.Cloudflare()
}

// register makes sure the account exists at the CA; one that does already
// is the usual case.
func register(ctx context.Context, acct ACMEAccount) error {
	a := &acme.Account{}
	if acct.Email != "" {
		a.Contact = []string{"mailto:" + acct.Email}
	}
	_, err := acct.Client.Register(ctx, a, acme.AcceptTOS)
	if err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return fmt.Errorf("let's encrypt: registering the account: %w", err)
	}
	return nil
}

// order runs one ACME order for want's hosts and returns the chain, leaf
// first.
func (o ACMEDNS01Issuer) order(ctx context.Context, c *acme.Client, cf *cloudflare.Client,
	want Certificate, csr []byte) ([][]byte, error) {
	ord, err := c.AuthorizeOrder(ctx, acme.DomainIDs(want.Hosts...))
	if err != nil {
		return nil, fmt.Errorf("let's encrypt: creating the order: %w", err)
	}
	if len(ord.AuthzURLs) > maxAuthorizations {
		return nil, fmt.Errorf("let's encrypt asked for %d authorizations; at most %d are expected",
			len(ord.AuthzURLs), maxAuthorizations)
	}
	for _, u := range ord.AuthzURLs {
		if err := o.authorize(ctx, c, cf, want, u); err != nil {
			return nil, err
		}
	}
	if ord, err = c.WaitOrder(ctx, ord.URI); err != nil {
		return nil, fmt.Errorf("let's encrypt: the order did not become ready: %w", err)
	}
	chain, _, err := c.CreateOrderCert(ctx, ord.FinalizeURL, csr, true)
	if err != nil {
		return nil, fmt.Errorf("let's encrypt: finalizing the order: %w", err)
	}
	if len(chain) == 0 {
		return nil, errors.New("let's encrypt returned no certificate")
	}
	return chain, nil
}

// authorize answers one authorization's DNS-01 challenge. The TXT record is
// removed whether the challenge succeeds or fails.
func (o ACMEDNS01Issuer) authorize(ctx context.Context, c *acme.Client, cf *cloudflare.Client,
	want Certificate, url string) error {
	z, err := c.GetAuthorization(ctx, url)
	if err != nil {
		return fmt.Errorf("let's encrypt: reading an authorization: %w", err)
	}
	if z.Status == acme.StatusValid {
		return nil
	}
	host := z.Identifier.Value
	if !slices.Contains(want.Hosts, host) {
		// The record is written in the operator's zone; only for a host the
		// certificate was asked for.
		return fmt.Errorf("let's encrypt asked to authorize %q, which was not requested", host)
	}
	i := slices.IndexFunc(z.Challenges, func(ch *acme.Challenge) bool { return ch.Type == "dns-01" })
	if i < 0 {
		return fmt.Errorf("let's encrypt offered no DNS-01 challenge for %s", host)
	}
	chal := z.Challenges[i]
	value, err := c.DNS01ChallengeRecord(chal.Token)
	if err != nil {
		return fmt.Errorf("let's encrypt: computing the challenge: %w", err)
	}
	name := "_acme-challenge." + host
	rec, err := cf.CreateDNSRecord(ctx, want.ZoneID, cloudflare.DNSRecord{
		Type: "TXT", Name: name, Content: value, TTL: challengeTTL, Comment: cloudflare.ManagedComment,
	})
	if err != nil {
		return fmt.Errorf("writing the challenge record %s: %w", name, err)
	}
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		_ = cf.DeleteDNSRecord(cctx, want.ZoneID, rec.ID)
	}()
	_ = o.propagated(ctx, name, value)
	if _, err := c.Accept(ctx, chal); err != nil {
		return fmt.Errorf("let's encrypt: accepting the challenge for %s: %w", host, err)
	}
	if _, err := c.WaitAuthorization(ctx, z.URI); err != nil {
		return fmt.Errorf("let's encrypt could not validate %s over DNS-01: %w", host, err)
	}
	return nil
}

func (o ACMEDNS01Issuer) propagated(ctx context.Context, name, value string) error {
	if o.Propagated != nil {
		return o.Propagated(ctx, name, value)
	}
	return WaitTXT(ctx, publicResolver(), name, value, propagationWait, propagationPoll)
}

// publicResolver asks Cloudflare's public resolver, which reads Cloudflare's
// authoritative servers, rather than a local resolver that may cache the
// name's absence.
func publicResolver() *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, "1.1.1.1:53")
	}}
}

// WaitTXT polls r until name has a TXT record equal to value, for at most
// wait.
func WaitTXT(ctx context.Context, r *net.Resolver, name, value string, wait, every time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if vals, err := r.LookupTXT(ctx, name); err == nil && slices.Contains(vals, value) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the challenge record %s was not visible yet: %w", name, ctx.Err())
		case <-t.C:
		}
	}
}
