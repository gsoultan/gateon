// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package servicetrust

import (
	"context"
	"errors"

	"github.com/gsoultan/gateon/internal/managedcert"
	"github.com/gsoultan/gateon/internal/tls/serviceca"
)

// ClientCertID is the managed certificate the gateway presents to services
// that require mutual TLS. There is one, shared by every such service and
// every replica, so its id is fixed rather than generated.
const ClientCertID = "gateon-service-client"

// clientHost is what the certificate list shows for it: it names no host.
const clientHost = "gateon service client"

// clientRenewBefore renews the 30-day certificate with ten days left, so a
// renewal that fails is retried hourly for ten days before services refuse
// the gateway.
const clientRenewBefore = serviceca.ClientLifetime / 3

// ClientIssuer issues and renews the gateway's client certificate from the
// service CA. It is a managedcert.Obtainer, so the managed-certificate
// renewer keeps the certificate current and writes it on every node.
type ClientIssuer struct {
	// Trust returns the service CA, or nil before first-run setup.
	Trust func() *Trust
}

// errNoTrust is a renewal attempted before there is a database.
var errNoTrust = errors.New("service CA is not available yet")

// Issue signs a fresh client certificate. It never creates the CA: a CA
// that has gone is not silently replaced by a renewal, because every
// instance trusts the old one.
func (c ClientIssuer) Issue(ctx context.Context, want managedcert.Certificate) (managedcert.Certificate, error) {
	t := c.trust()
	if t == nil {
		return managedcert.Certificate{}, errNoTrust
	}
	rec, ok, err := t.rows.caGet(ctx, false)
	if err != nil {
		return managedcert.Certificate{}, err
	}
	if !ok {
		return managedcert.Certificate{}, errors.New("service CA: there is no CA to sign the gateway's certificate")
	}
	ca, err := authority(rec)
	if err != nil {
		return managedcert.Certificate{}, err
	}
	issued, err := ca.IssueClient(t.now().UTC())
	if err != nil {
		return managedcert.Certificate{}, err
	}
	want.Hosts, want.KeyType = []string{clientHost}, managedcert.KeyECDSAP256
	want.Issuer, want.ProviderCertID = managedcert.IssuerGateonServiceClient, ""
	want.CertPEM, want.KeyPEM = issued.CertPEM, issued.KeyPEM
	want.NotAfter, want.RenewAfter = issued.NotAfter, issued.NotAfter.Add(-clientRenewBefore)
	return want, nil
}

func (c ClientIssuer) trust() *Trust {
	if c.Trust == nil {
		return nil
	}
	return c.Trust()
}

// EnsureClient creates the CA if there is none, then the gateway's client
// certificate if there is none, and returns the certificate with its key.
// Replicas racing to create either end with the same one.
func EnsureClient(ctx context.Context, t *Trust, certs *managedcert.Store) (managedcert.Certificate, error) {
	if certs == nil {
		return managedcert.Certificate{}, errNoTrust
	}
	if _, err := t.ensure(ctx); err != nil {
		return managedcert.Certificate{}, err
	}
	got, err := certs.Get(ctx, ClientCertID)
	if !errors.Is(err, managedcert.ErrNotFound) {
		return got, err
	}
	fresh, err := ClientIssuer{Trust: func() *Trust { return t }}.Issue(ctx, managedcert.Certificate{ID: ClientCertID})
	if err != nil {
		return managedcert.Certificate{}, err
	}
	return certs.AddOnce(ctx, fresh)
}
