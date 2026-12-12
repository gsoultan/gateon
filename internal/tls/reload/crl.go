// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package reload

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"sync/atomic"
	"time"
)

// MaxCRLBytes bounds a revocation list file. A service CA's list holds one
// entry per revoked instance certificate, a few dozen bytes each.
const MaxCRLBytes = 1 << 20

// ErrRevoked is returned for a peer whose certificate the list names.
var ErrRevoked = errors.New("the service's certificate has been revoked")

// ErrStaleCRL is returned when the list is past its next update. Revocation
// that has stopped being renewed is refused rather than ignored: a list
// nobody re-signs is the same as no list, and an operator who revoked a
// stolen key is relying on it.
var ErrStaleCRL = errors.New("the revocation list is out of date")

// CRL is a revocation list read from a file, checked against each peer.
type CRL struct {
	path string
	clock
	cur atomic.Pointer[crlState]
	// OnError is told when a changed list could not be read; the previous
	// list keeps being used. Optional.
	OnError func(error)
}

type crlState struct {
	list    *x509.RevocationList
	revoked map[string]struct{} // serial numbers, base 16
	at      stamp
}

// NewCRL loads the list now, so a configuration that names a file it cannot
// read is refused when it is saved.
func NewCRL(path string) (*CRL, error) {
	c := &CRL{path: path}
	c.now = time.Now
	st, err := loadCRL(path)
	if err != nil {
		return nil, err
	}
	c.cur.Store(st)
	c.next.Store(c.now().Add(Interval).UnixNano())
	return c, nil
}

// Verify is a tls.Config.VerifyConnection: after the chain has been
// verified, it refuses a peer the list revokes, a list not signed by the
// peer's issuer, and a list past its next update.
func (c *CRL) Verify(cs tls.ConnectionState) error {
	st := c.current()
	if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) < 2 {
		return errors.New("revocation check: the service's certificate chain was not verified")
	}
	leaf, issuer := cs.VerifiedChains[0][0], cs.VerifiedChains[0][1]
	if err := st.list.CheckSignatureFrom(issuer); err != nil {
		return fmt.Errorf("revocation check: the list is not signed by the service's CA: %w", err)
	}
	if c.now().After(st.list.NextUpdate) {
		return ErrStaleCRL
	}
	if _, ok := st.revoked[leaf.SerialNumber.Text(16)]; ok {
		return ErrRevoked
	}
	return nil
}

func (c *CRL) current() *crlState {
	cur := c.cur.Load()
	if !c.due() {
		return cur
	}
	if at, err := stampOf(c.path); err == nil && at.same(cur.at) {
		return cur
	}
	st, err := loadCRL(c.path)
	if err != nil {
		if c.OnError != nil {
			c.OnError(err)
		}
		return cur
	}
	c.cur.Store(st)
	return st
}

func loadCRL(path string) (*crlState, error) {
	at, err := stampOf(path)
	if err != nil {
		return nil, fmt.Errorf("revocation list: %w", err)
	}
	f, err := os.Open(path) // #nosec G304 -- a path from the operator's backend TLS settings
	if err != nil {
		return nil, fmt.Errorf("revocation list: %w", err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, MaxCRLBytes+1))
	if err != nil {
		return nil, fmt.Errorf("revocation list: %w", err)
	}
	if len(raw) > MaxCRLBytes {
		return nil, fmt.Errorf("revocation list is larger than %d bytes", MaxCRLBytes)
	}
	der := raw
	if block, _ := pem.Decode(raw); block != nil {
		der = block.Bytes
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, fmt.Errorf("revocation list: %w", err)
	}
	revoked := make(map[string]struct{}, len(list.RevokedCertificateEntries))
	for _, e := range list.RevokedCertificateEntries {
		revoked[e.SerialNumber.Text(16)] = struct{}{}
	}
	return &crlState{list: list, revoked: revoked, at: at}, nil
}
