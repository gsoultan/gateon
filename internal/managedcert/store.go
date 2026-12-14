// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Package managedcert keeps the certificates the gateway obtained itself and
// renews: Cloudflare Origin CA now, Let's Encrypt over DNS-01 later (ADR
// 0115). The management database is the source of truth, so replicas share
// one certificate.
package managedcert

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gsoultan/gateon/internal/config"
	"github.com/gsoultan/gateon/internal/db/stormdb"
	"github.com/gsoultan/storm/v2/runtime"
)

// Issuer is who signed a managed certificate.
type Issuer string

// The issuers a managed certificate can have.
const (
	IssuerCloudflareOriginCA Issuer = "cloudflare_origin_ca"
	IssuerACMEDNS01          Issuer = "acme_dns01"
	// IssuerGateonServiceClient is the gateway's own client certificate for
	// mutual TLS to services, signed by its service CA (ADR 0115, phase 2).
	IssuerGateonServiceClient Issuer = "gateon_service_client"
	// IssuerGateonOriginPull is a zone's origin-pull certificate, signed by
	// the gateway's origin-pull CA and uploaded to Cloudflare, which presents
	// it (ADR 0115, phase 3). The gateway never serves it, so no node writes
	// its files.
	IssuerGateonOriginPull Issuer = "gateon_origin_pull"
)

// Served reports whether the gateway presents certificates from i itself,
// and so whether each node writes their files.
func (i Issuer) Served() bool { return i != IssuerGateonOriginPull }

// MaxPageSize bounds one List page.
const MaxPageSize = 100

// ErrNotFound is returned for an id the table does not hold.
var ErrNotFound = errors.New("managed certificate not found")

// Certificate is one managed certificate. KeyPEM is the plaintext key in
// memory only; the table holds it encrypted when GATEON_ENCRYPTION_KEY is
// set, and List never returns it.
type Certificate struct {
	ID             string
	Hosts          []string
	Issuer         Issuer
	KeyType        string
	ZoneID         string
	ProviderCertID string
	CertPEM        string
	KeyPEM         string
	NotAfter       time.Time
	RenewAfter     time.Time
	LastAttemptAt  time.Time
	LastError      string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// record is a row of managed_certificates: the fields of each generated Row,
// in the same order and of the same types, so a Row converts to one and back.
type record struct {
	ID             string
	Hosts          string
	Issuer         string
	KeyType        string
	ZoneID         string
	ProviderCertID string
	CertPem        string
	KeyPem         string
	NotAfter       time.Time
	RenewAfter     time.Time
	LastAttemptAt  runtime.Null[time.Time]
	LastError      string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// rows is the table, through the code storm generated for one dialect.
type rows interface {
	count(ctx context.Context) (int64, error)
	insert(ctx context.Context, rec *record) error
	replace(ctx context.Context, rec *record) error
	byID(ctx context.Context, id string) (record, bool, error)
	page(ctx context.Context, limit, offset int64) ([]record, error)
	due(ctx context.Context, at time.Time, limit int64) ([]record, error)
	failed(ctx context.Context, id string, at time.Time, msg string) error
	remove(ctx context.Context, id string) error
}

// Store keeps managed certificates in the management database. It is safe
// for concurrent use.
type Store struct {
	rows rows
	now  func() time.Time
}

// NewStore keeps certificates in database, whose schema db.Migrate has
// brought to migration 75 or later.
func NewStore(database *stormdb.DB) *Store {
	var r rows = sqliteRows{ex: database}
	if database.Postgres {
		r = pgRows{ex: database}
	}
	return &Store{rows: r, now: time.Now}
}

// Add stores a new certificate and returns it with its id.
func (s *Store) Add(ctx context.Context, c Certificate) (Certificate, error) {
	now := s.now().UTC()
	c.ID, c.CreatedAt, c.UpdatedAt = uuid.NewString(), now, now
	rec, err := recordOf(&c)
	if err != nil {
		return Certificate{}, err
	}
	if err := s.rows.insert(ctx, &rec); err != nil {
		return Certificate{}, fmt.Errorf("store managed certificate: %w", err)
	}
	return c, nil
}

// AddOnce stores c under its own id, c.ID, unless that id is already
// stored, and returns what the table holds. It is for a certificate there
// is exactly one of: two replicas adding it at once both insert the same
// id, and the loser reads the winner's.
func (s *Store) AddOnce(ctx context.Context, c Certificate) (Certificate, error) {
	if c.ID == "" {
		return Certificate{}, errors.New("AddOnce needs the certificate's id")
	}
	if got, err := s.Get(ctx, c.ID); !errors.Is(err, ErrNotFound) {
		return got, err
	}
	now := s.now().UTC()
	c.CreatedAt, c.UpdatedAt = now, now
	rec, err := recordOf(&c)
	if err != nil {
		return Certificate{}, err
	}
	if err := s.rows.insert(ctx, &rec); err != nil {
		if got, gerr := s.Get(ctx, c.ID); gerr == nil {
			return got, nil
		}
		return Certificate{}, fmt.Errorf("store managed certificate: %w", err)
	}
	return c, nil
}

// Renewed replaces c's certificate, key and dates after a renewal, and
// clears its last error.
func (s *Store) Renewed(ctx context.Context, c Certificate) error {
	c.UpdatedAt, c.LastError = s.now().UTC(), ""
	rec, err := recordOf(&c)
	if err != nil {
		return err
	}
	if err := s.rows.replace(ctx, &rec); err != nil {
		return fmt.Errorf("update managed certificate %s: %w", c.ID, err)
	}
	return nil
}

// Failed records a renewal attempt that did not succeed. The certificate
// keeps being served until it expires.
func (s *Store) Failed(ctx context.Context, id, msg string) error {
	return s.rows.failed(ctx, id, s.now().UTC(), msg)
}

// Get returns certificate id with its key.
func (s *Store) Get(ctx context.Context, id string) (Certificate, error) {
	rec, ok, err := s.rows.byID(ctx, id)
	if err != nil {
		return Certificate{}, fmt.Errorf("read managed certificate: %w", err)
	}
	if !ok {
		return Certificate{}, ErrNotFound
	}
	return certificateOf(&rec, true)
}

// List returns a page of certificates, soonest renewal first, without their
// keys, and how many there are.
func (s *Store) List(ctx context.Context, page, pageSize int) ([]Certificate, int, error) {
	if pageSize <= 0 || pageSize > MaxPageSize {
		pageSize = MaxPageSize
	}
	total, err := s.rows.count(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("count managed certificates: %w", err)
	}
	recs, err := s.rows.page(ctx, int64(pageSize), int64(max(page, 0)*pageSize))
	if err != nil {
		return nil, 0, fmt.Errorf("list managed certificates: %w", err)
	}
	out, err := certificatesOf(recs, false)
	return out, int(total), err
}

// Due returns at most limit certificates whose renewal time is at or before
// at, soonest first, with their keys.
func (s *Store) Due(ctx context.Context, at time.Time, limit int) ([]Certificate, error) {
	recs, err := s.rows.due(ctx, at.UTC(), int64(limit))
	if err != nil {
		return nil, fmt.Errorf("list due managed certificates: %w", err)
	}
	return certificatesOf(recs, true)
}

// Delete removes certificate id.
func (s *Store) Delete(ctx context.Context, id string) error {
	if err := s.rows.remove(ctx, id); err != nil {
		if errors.Is(err, runtime.ErrNoRow) {
			return ErrNotFound
		}
		return fmt.Errorf("delete managed certificate: %w", err)
	}
	return nil
}

func recordOf(c *Certificate) (record, error) {
	if len(c.Hosts) == 0 || c.CertPEM == "" || c.KeyPEM == "" || c.Issuer == "" {
		return record{}, errors.New("a managed certificate needs hosts, an issuer, a certificate and a key")
	}
	hosts := slices.Sorted(slices.Values(c.Hosts))
	return record{ID: c.ID, Hosts: strings.Join(hosts, ","), Issuer: string(c.Issuer),
		KeyType: c.KeyType, ZoneID: c.ZoneID, ProviderCertID: c.ProviderCertID,
		CertPem: c.CertPEM, KeyPem: config.EncryptIfKeySet(c.KeyPEM),
		NotAfter: c.NotAfter.UTC(), RenewAfter: c.RenewAfter.UTC(),
		LastAttemptAt: runtime.Null[time.Time]{V: c.LastAttemptAt.UTC(), Valid: !c.LastAttemptAt.IsZero()},
		LastError:     c.LastError, CreatedAt: c.CreatedAt.UTC(), UpdatedAt: c.UpdatedAt.UTC()}, nil
}

func certificateOf(r *record, withKey bool) (Certificate, error) {
	c := Certificate{ID: r.ID, Hosts: strings.Split(r.Hosts, ","), Issuer: Issuer(r.Issuer),
		KeyType: r.KeyType, ZoneID: r.ZoneID, ProviderCertID: r.ProviderCertID, CertPEM: r.CertPem,
		NotAfter: r.NotAfter, RenewAfter: r.RenewAfter, LastError: r.LastError,
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
	if r.LastAttemptAt.Valid {
		c.LastAttemptAt = r.LastAttemptAt.V
	}
	if withKey {
		key, err := config.DecryptStrict(r.KeyPem)
		if err != nil {
			return Certificate{}, fmt.Errorf("managed certificate %s: %w", r.ID, err)
		}
		c.KeyPEM = key
	}
	return c, nil
}

func certificatesOf(recs []record, withKey bool) ([]Certificate, error) {
	out := make([]Certificate, 0, len(recs))
	for i := range recs {
		c, err := certificateOf(&recs[i], withKey)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}
