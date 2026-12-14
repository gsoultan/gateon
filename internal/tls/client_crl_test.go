// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package tls

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gsoultan/gateon/internal/tls/serviceca"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// A revocation list checked over a chain nobody verified proves nothing, so
// a configuration that asks for one without a CA, or with verification off,
// is refused when it is saved rather than quietly checking nothing.
func TestARevocationListNeedsAVerifiedChain(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM, err := serviceca.NewAuthority(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := serviceca.ParseAuthority(certPEM, keyPEM)
	crlPEM, _ := ca.RevocationList(time.Now(), 1, nil)
	caFile, crlFile := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.crl")
	_ = os.WriteFile(caFile, []byte(certPEM), 0o600)
	_ = os.WriteFile(crlFile, []byte(crlPEM), 0o600)

	for name, cfg := range map[string]*gateonv1.TlsClientConfig{
		"no CA":            {Enabled: true, CrlFile: crlFile},
		"verification off": {Enabled: true, CaFile: caFile, CrlFile: crlFile, SkipVerify: true},
		"missing list":     {Enabled: true, CaFile: caFile, CrlFile: filepath.Join(dir, "none.crl")},
	} {
		if err := ValidateClientConfig(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	built, err := CreateTLSClientConfig(&gateonv1.TlsClientConfig{Enabled: true, CaFile: caFile, CrlFile: crlFile})
	if err != nil {
		t.Fatal(err)
	}
	if built.VerifyConnection == nil {
		t.Fatal("the list is not checked on connections")
	}
}
