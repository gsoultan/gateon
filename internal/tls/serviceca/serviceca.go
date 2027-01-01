// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Package serviceca is the private CA that lets the gateway and its services
// verify each other with mutual TLS, without the operator running a CA (ADR
// 0115, phase 2). It only does the cryptography: it creates the CA, issues the
// gateway's client certificate and each instance's server certificate, and
// signs the revocation list. Where the CA and the certificates are kept is the
// caller's business.
//
// The CA is a trust anchor only between the gateway and its services. It
// signs no certificate for a public name on purpose of serving visitors, and
// the gateway never offers it as a trust anchor for client-facing TLS. Its
// reach is held by construction rather than by policy:
//
//   - path length 0: it signs leaves, never another CA;
//   - extended key usage on the CA itself, which Go and OpenSSL enforce down
//     the chain: server and client authentication only, never code or mail;
//   - the gateway's certificate is client-only and an instance's is
//     server-only, so a key stolen from an instance cannot call another
//     instance as the gateway.
package serviceca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"
	"time"
)

// Lifetimes. The CA outlives every certificate it signs; the gateway's
// certificate is short because the gateway renews it itself; an instance's is
// a year because a person installs it.
const (
	CALifetime       = 10 * 365 * 24 * time.Hour
	ClientLifetime   = 30 * 24 * time.Hour
	InstanceLifetime = 365 * 24 * time.Hour
	// CRLLifetime is how long a signed revocation list stays valid. It is
	// re-signed well before then; a list past its next update is refused.
	CRLLifetime = 7 * 24 * time.Hour
	// backdate absorbs clock skew between the gateway and an instance.
	backdate = 5 * time.Minute
)

// ClientURI names the gateway in its client certificate, so an instance can
// check that the caller is the gateway and not merely someone the CA signed.
const ClientURI = "urn:gateon:service-client"

// MaxNames bounds the names one instance certificate carries.
const MaxNames = 8

// ErrBadName is returned for an instance name that is neither an IP address
// nor a host name.
var ErrBadName = errors.New("not an IP address or host name")

// Authority is the CA: its certificate and its key.
type Authority struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

// Issued is a certificate the CA signed, with its key.
type Issued struct {
	CertPEM string
	KeyPEM  string
	Serial  *big.Int
	// Fingerprint is the SHA-256 of the DER certificate, lowercase hex.
	Fingerprint string
	NotAfter    time.Time
}

// NewAuthority creates the service CA. Its name carries a random suffix, so
// two gateways' CAs are told apart in an instance's logs.
func NewAuthority(now time.Time) (certPEM, keyPEM string, err error) {
	return NewNamedAuthority(now, "Gateon service CA")
}

// NewNamedAuthority creates a CA named name, with the same random suffix.
// Each of the gateway's CAs signs for one purpose only, so a certificate one
// of them issued is never accepted where another's is expected.
func NewNamedAuthority(now time.Time, name string) (certPEM, keyPEM string, err error) {
	// P-384 for the CA, which lives ten years and whose key cannot be rolled
	// without reinstalling ca.crt on every instance; leaves stay P-256, which
	// is cheaper in every handshake and is replaced within a year.
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("service CA key: %w", err)
	}
	serial, err := newSerial()
	if err != nil {
		return "", "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name + " " + serial.Text(16)[:8], Organization: []string{"Gateon"}},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(CALifetime),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", fmt.Errorf("service CA certificate: %w", err)
	}
	keyPEM, err = encodeKey(key)
	if err != nil {
		return "", "", err
	}
	return encodeCert(der), keyPEM, nil
}

// ParseAuthority reads a CA created by NewAuthority.
func ParseAuthority(certPEM, keyPEM string) (*Authority, error) {
	cert, err := ParseCert(certPEM)
	if err != nil {
		return nil, err
	}
	if !cert.IsCA {
		return nil, errors.New("service CA: certificate is not a CA")
	}
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, errors.New("service CA: no key")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("service CA key: %w", err)
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("service CA: key cannot sign")
	}
	if !publicKeysEqual(signer.Public(), cert.PublicKey) {
		return nil, errors.New("service CA: key does not match the certificate")
	}
	return &Authority{Cert: cert, Key: signer}, nil
}

// IssueClient issues the gateway's client certificate.
func (a *Authority) IssueClient(now time.Time) (Issued, error) {
	u, _ := url.Parse(ClientURI)
	return a.issue(now, ClientLifetime, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "gateon"},
		URIs:        []*url.URL{u},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
}

// OriginPullLifetime is how long a zone's origin-pull certificate lives. The
// gateway renews it itself, 30 days before it expires.
const OriginPullLifetime = 365 * 24 * time.Hour

// OriginPullURI prefixes the URI that names the zone an origin-pull
// certificate was issued for.
const OriginPullURI = "urn:gateon:cloudflare-origin-pull:"

// IssueOriginPull issues the client certificate Cloudflare presents to the
// gateway for one zone (Authenticated Origin Pulls with the zone's own
// certificate). It is a client certificate and nothing else.
func (a *Authority) IssueOriginPull(now time.Time, zoneID, zoneName string) (Issued, error) {
	if zoneID == "" || !validHostName(zoneName) {
		return Issued{}, errors.New("an origin-pull certificate needs the zone's id and name")
	}
	u, err := url.Parse(OriginPullURI + url.PathEscape(zoneID))
	if err != nil {
		return Issued{}, err
	}
	return a.issue(now, OriginPullLifetime, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "Cloudflare origin pull for " + zoneName},
		URIs:        []*url.URL{u},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
}

// IssueInstance issues a server certificate for one instance of a service,
// valid for each of names: IP addresses or host names, ports stripped.
func (a *Authority) IssueInstance(now time.Time, names []string) (Issued, error) {
	tmpl := &x509.Certificate{
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if len(names) == 0 || len(names) > MaxNames {
		return Issued{}, fmt.Errorf("an instance certificate needs 1 to %d names", MaxNames)
	}
	for _, n := range names {
		host := HostOf(n)
		if ip := net.ParseIP(host); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
			continue
		}
		if !validHostName(host) {
			return Issued{}, fmt.Errorf("instance %q: %w", n, ErrBadName)
		}
		tmpl.DNSNames = append(tmpl.DNSNames, strings.ToLower(host))
	}
	tmpl.Subject = pkix.Name{CommonName: HostOf(names[0])}
	return a.issue(now, InstanceLifetime, tmpl)
}

// RevocationList signs a CRL listing revoked, numbered number. It is valid
// for CRLLifetime.
func (a *Authority) RevocationList(now time.Time, number int64, revoked []x509.RevocationListEntry) (string, error) {
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(number),
		ThisUpdate:                now.Add(-backdate),
		NextUpdate:                now.Add(CRLLifetime),
		RevokedCertificateEntries: revoked,
	}, a.Cert, a.Key)
	if err != nil {
		return "", fmt.Errorf("service CA revocation list: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})), nil
}

func (a *Authority) issue(now time.Time, life time.Duration, tmpl *x509.Certificate) (Issued, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Issued{}, fmt.Errorf("certificate key: %w", err)
	}
	serial, err := newSerial()
	if err != nil {
		return Issued{}, err
	}
	notAfter := now.Add(life)
	if notAfter.After(a.Cert.NotAfter) {
		notAfter = a.Cert.NotAfter
	}
	tmpl.SerialNumber, tmpl.NotBefore, tmpl.NotAfter = serial, now.Add(-backdate), notAfter
	tmpl.BasicConstraintsValid = true
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.Cert, &key.PublicKey, a.Key)
	if err != nil {
		return Issued{}, fmt.Errorf("sign certificate: %w", err)
	}
	keyPEM, err := encodeKey(key)
	if err != nil {
		return Issued{}, err
	}
	sum := sha256.Sum256(der)
	return Issued{CertPEM: encodeCert(der), KeyPEM: keyPEM, Serial: serial,
		Fingerprint: hex.EncodeToString(sum[:]), NotAfter: notAfter}, nil
}

// ParseCert reads the first certificate in a PEM string.
func ParseCert(certPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("no certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// HostOf is name without a port or brackets: "10.0.0.12:8080" is
// "10.0.0.12", "[fd00::1]:9000" is "fd00::1", and a bare "fd00::1" is itself.
func HostOf(name string) string {
	name = strings.TrimSpace(name)
	if h, _, err := net.SplitHostPort(name); err == nil {
		return h
	}
	return strings.Trim(name, "[]")
}

func validHostName(h string) bool {
	if h == "" || len(h) > 253 || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if !validLabel(label) {
			return false
		}
	}
	return true
}

// validLabel is one DNS label: letters, digits and inner hyphens, at most 63.
func validLabel(label string) bool {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, c := range label {
		if c != '-' && (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return true
}

func newSerial() (*big.Int, error) {
	s, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, fmt.Errorf("certificate serial: %w", err)
	}
	return s.Add(s, big.NewInt(1)), nil
}

func encodeCert(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func encodeKey(key *ecdsa.PrivateKey) (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", fmt.Errorf("encode key: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	pa, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && pa.Equal(b)
}
