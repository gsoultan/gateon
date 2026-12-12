// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package managedcert

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/gsoultan/gateon/internal/cloudflare"
)

// Key types a managed certificate can have. ECDSA P-256 is the default
// everywhere (ADR 0115); RSA is an explicit choice for an old client.
const (
	KeyECDSAP256 = "ecdsa-p256"
	KeyRSA2048   = "rsa-2048"
)

const (
	// originValidityDays is a year, not Cloudflare's 15-year default: a key
	// that leaks stops working within a year, and renewal is automatic.
	originValidityDays = 365
	// renewBefore is how long before expiry a certificate is renewed.
	renewBefore = 30 * 24 * time.Hour
)

// OriginCAIssuer issues Cloudflare Origin CA certificates. The private key
// is generated here and never leaves the gateway; Cloudflare sees only the
// CSR.
type OriginCAIssuer struct {
	// Cloudflare returns a client for the saved token, or nil when none is
	// saved.
	Cloudflare func() *cloudflare.Client
}

// Issue obtains a certificate for want's hosts and key type, in want's zone.
// The result is ready for Store.Add, or, with want's id, Store.Renewed.
func (o OriginCAIssuer) Issue(ctx context.Context, want Certificate) (Certificate, error) {
	cf := o.client()
	if cf == nil {
		return Certificate{}, cloudflare.ErrNoToken
	}
	key, keyPEM, err := newKey(want.KeyType)
	if err != nil {
		return Certificate{}, err
	}
	csr, err := newCSR(key, want.Hosts)
	if err != nil {
		return Certificate{}, err
	}
	reqType := cloudflare.OriginECC
	if want.KeyType == KeyRSA2048 {
		reqType = cloudflare.OriginRSA
	}
	got, err := cf.CreateOriginCert(ctx, cloudflare.OriginCertRequest{
		CSR: csr, Hostnames: want.Hosts, RequestType: reqType, ValidityDays: originValidityDays,
	})
	if err != nil {
		return Certificate{}, err
	}
	notAfter, err := leafNotAfter(got.Certificate)
	if err != nil {
		return Certificate{}, err
	}
	want.Issuer, want.ProviderCertID = IssuerCloudflareOriginCA, got.ID
	want.CertPEM, want.KeyPEM = got.Certificate, keyPEM
	want.NotAfter, want.RenewAfter = notAfter, notAfter.Add(-renewBefore)
	return want, nil
}

// Revoke revokes c at Cloudflare.
func (o OriginCAIssuer) Revoke(ctx context.Context, c Certificate) error {
	cf := o.client()
	if cf == nil {
		return cloudflare.ErrNoToken
	}
	return cf.RevokeOriginCert(ctx, c.ProviderCertID)
}

func (o OriginCAIssuer) client() *cloudflare.Client {
	if o.Cloudflare == nil {
		return nil
	}
	return o.Cloudflare()
}

// newKey generates a key of kind ("" is ECDSA P-256) and its PKCS #8 PEM.
func newKey(kind string) (crypto.Signer, string, error) {
	var key crypto.Signer
	var err error
	switch kind {
	case "", KeyECDSAP256:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case KeyRSA2048:
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	default:
		return nil, "", fmt.Errorf("unknown key type %q", kind)
	}
	if err != nil {
		return nil, "", fmt.Errorf("generate key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, "", fmt.Errorf("encode key: %w", err)
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

func newCSR(key crypto.Signer, hosts []string) (string, error) {
	if len(hosts) == 0 {
		return "", errors.New("a certificate needs at least one host")
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: hosts[0]}, DNSNames: hosts,
	}, key)
	if err != nil {
		return "", fmt.Errorf("create CSR: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// leafNotAfter reads the expiry from the first certificate in chainPEM,
// rather than trusting the validity that was asked for.
func leafNotAfter(chainPEM string) (time.Time, error) {
	block, _ := pem.Decode([]byte(chainPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return time.Time{}, errors.New("cloudflare returned no PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse issued certificate: %w", err)
	}
	return cert.NotAfter.UTC(), nil
}
