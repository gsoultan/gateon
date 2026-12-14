// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Package reload keeps what the gateway reads from files for its outbound
// TLS current without rebuilding the connection pool: a client key pair that
// is renewed on disk, and a revocation list that is re-signed on disk.
//
// A backend transport is built when a route is first served and lives until
// the configuration changes. A client certificate loaded into it once is
// presented until the transport is rebuilt, so a certificate the gateway
// renews every 30 days would expire inside a running pool and every service
// that requires it would start refusing the gateway. Both types here look at
// their file at most once per Interval, during a handshake, and swap in what
// they read through an atomic pointer: no lock is taken, and a handshake
// that finds nothing due costs one atomic load.
package reload

import (
	"crypto/tls"
	"os"
	"sync/atomic"
	"time"
)

// Interval is how often a file is looked at again. A renewal reaches new
// handshakes within it.
const Interval = 10 * time.Second

// stamp is a file's identity for "has it changed": which file it is, its
// size and its modification time. A rename-into-place write is a new file
// even when it lands in the same clock tick with the same size, which two
// keys of one type always have.
type stamp struct {
	fi os.FileInfo
}

func stampOf(path string) (stamp, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return stamp{}, err
	}
	return stamp{fi: fi}, nil
}

func (s stamp) same(o stamp) bool {
	return s.fi != nil && o.fi != nil && os.SameFile(s.fi, o.fi) &&
		s.fi.Size() == o.fi.Size() && s.fi.ModTime().Equal(o.fi.ModTime())
}

// clock decides when a file is looked at again.
type clock struct {
	next atomic.Int64 // unix nanoseconds before which the file is not looked at
	now  func() time.Time
}

// due reports whether it is time to look at the file again, and claims the
// look, so that concurrent handshakes do not all stat it.
func (c *clock) due() bool {
	now := c.now()
	n := c.next.Load()
	if now.UnixNano() < n {
		return false
	}
	return c.next.CompareAndSwap(n, now.Add(Interval).UnixNano())
}

// KeyPair is a client certificate and key read from two files.
type KeyPair struct {
	certPath, keyPath string
	clock
	cur atomic.Pointer[pairState]
	// OnError is told when a changed pair could not be read; the previous
	// pair keeps being presented. Optional.
	OnError func(error)
}

type pairState struct {
	pair       *tls.Certificate
	cert, keyS stamp
}

// NewKeyPair loads the pair now, so a configuration that names files it
// cannot read is refused when it is saved, not at the first request.
func NewKeyPair(certPath, keyPath string) (*KeyPair, error) {
	k := &KeyPair{certPath: certPath, keyPath: keyPath}
	k.now = time.Now
	st, err := loadPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	k.cur.Store(st)
	k.next.Store(k.now().Add(Interval).UnixNano())
	return k, nil
}

// Certificate is the pair as it is now, for tls.Config.GetClientCertificate.
// A pair that changed on disk and cannot be read -- a renewal caught between
// writing the key and the certificate -- leaves the previous pair in place
// until the next look.
func (k *KeyPair) Certificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	cur := k.cur.Load()
	if !k.due() {
		return cur.pair, nil
	}
	cs, err1 := stampOf(k.certPath)
	ks, err2 := stampOf(k.keyPath)
	if err1 == nil && err2 == nil && cs.same(cur.cert) && ks.same(cur.keyS) {
		return cur.pair, nil
	}
	st, err := loadPair(k.certPath, k.keyPath)
	if err != nil {
		if k.OnError != nil {
			k.OnError(err)
		}
		return cur.pair, nil
	}
	k.cur.Store(st)
	return st.pair, nil
}

func loadPair(certPath, keyPath string) (*pairState, error) {
	cs, err := stampOf(certPath)
	if err != nil {
		return nil, err
	}
	ks, err := stampOf(keyPath)
	if err != nil {
		return nil, err
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	return &pairState{pair: &pair, cert: cs, keyS: ks}, nil
}
