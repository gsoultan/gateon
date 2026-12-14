// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package servicetrust

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/gsoultan/gateon/internal/config"
	"github.com/gsoultan/gateon/internal/db/stormdb"
	"github.com/gsoultan/gateon/internal/tls/serviceca"
	"github.com/gsoultan/storm/v2/runtime"
)

// Bounds on what the ledger holds and lists.
const (
	// MaxPerService bounds the certificates one service's instances are
	// issued over its life, revoked ones included: a service has at most 64
	// instances (the wizard's cap), each re-issued a few times.
	MaxPerService = 512
	// MaxPageSize bounds one List page.
	MaxPageSize = 100
	// maxRevoked bounds the revocation list. Past it the oldest revocations
	// would fall off, so revoking is refused instead (ErrTooManyRevoked).
	maxRevoked = 10000
	// resignBefore is how long before its next update the list is re-signed.
	// The list lives serviceca.CRLLifetime (7 days), so this leaves four days
	// for a gateway that was down to come back before services are refused.
	resignBefore = 4 * 24 * time.Hour
)

// Errors a caller maps to a refusal.
var (
	ErrNoEncryptionKey = errors.New("mutual TLS to services needs GATEON_ENCRYPTION_KEY, " +
		"so that the service CA's key is never stored in the clear")
	ErrNotFound       = errors.New("instance certificate not found")
	ErrTooMany        = fmt.Errorf("a service may be issued at most %d instance certificates", MaxPerService)
	ErrTooManyRevoked = fmt.Errorf("the revocation list is full (%d entries)", maxRevoked)
)

// Instance is one certificate issued to one instance of a service. It never
// carries the key.
type Instance struct {
	Serial      string
	ServiceID   string
	Instance    string
	Fingerprint string
	NotAfter    time.Time
	IssuedAt    time.Time
	IssuedBy    string
	RevokedAt   time.Time // zero when not revoked
}

// Trust is the service CA in the management database. It is safe for
// concurrent use; replicas share it through the database.
type Trust struct {
	rows rows
	now  func() time.Time
}

// New keeps the service CA in database, whose schema db.Migrate has brought
// to migration 76 or later.
func New(database *stormdb.DB) *Trust {
	return &Trust{rows: newRows(database), now: time.Now}
}

// CACertificate returns the CA certificate and the current revocation list,
// creating the CA the first time. It never returns the key.
func (t *Trust) CACertificate(ctx context.Context) (certPEM, crlPEM string, err error) {
	rec, err := t.ensure(ctx)
	if err != nil {
		return "", "", err
	}
	return rec.CertPem, rec.CrlPem, nil
}

// Existing returns the CA certificate and revocation list when the CA has
// been created, and ok false when it has not. It never creates one: a node
// writing files must not be the one that brings a trust anchor into being.
func (t *Trust) Existing(ctx context.Context) (certPEM, crlPEM string, ok bool, err error) {
	rec, ok, err := t.rows.caGet(ctx, false)
	if err != nil || !ok {
		return "", "", false, err
	}
	return rec.CertPem, rec.CrlPem, true, nil
}

// ensure returns the CA row, creating the CA and its first, empty
// revocation list when there is none. Two replicas creating it at once both
// insert the same id; the loser reads the winner's.
func (t *Trust) ensure(ctx context.Context) (caRecord, error) {
	if rec, ok, err := t.rows.caGet(ctx, false); err != nil || ok {
		return rec, err
	}
	now := t.now().UTC()
	certPEM, keyPEM, err := serviceca.NewAuthority(now)
	if err != nil {
		return caRecord{}, err
	}
	sealed, err := config.EncryptStrict(keyPEM)
	if err != nil {
		if errors.Is(err, config.ErrEncryptionKeyMissing) {
			return caRecord{}, ErrNoEncryptionKey
		}
		return caRecord{}, err
	}
	ca, err := serviceca.ParseAuthority(certPEM, keyPEM)
	if err != nil {
		return caRecord{}, err
	}
	crlPEM, err := ca.RevocationList(now, 1, nil)
	if err != nil {
		return caRecord{}, err
	}
	rec := caRecord{ID: caID, CertPem: certPEM, KeyPem: sealed, CrlPem: crlPEM, CrlNumber: 1,
		CrlNextUpdate: runtime.Null[time.Time]{V: now.Add(serviceca.CRLLifetime), Valid: true},
		CreatedAt:     now, UpdatedAt: now}
	if err := t.rows.caInsert(ctx, &rec); err != nil {
		if again, ok, gerr := t.rows.caGet(ctx, false); gerr == nil && ok {
			return again, nil
		}
		return caRecord{}, fmt.Errorf("store service CA: %w", err)
	}
	return rec, nil
}

// authority opens the CA's key. It is only ever in memory for one signing.
func authority(rec caRecord) (*serviceca.Authority, error) {
	key, err := config.DecryptStrict(rec.KeyPem)
	if err != nil {
		return nil, fmt.Errorf("service CA key: %w", err)
	}
	return serviceca.ParseAuthority(rec.CertPem, key)
}

// IssueClient issues the gateway's client certificate, creating the CA the
// first time.
func (t *Trust) IssueClient(ctx context.Context) (serviceca.Issued, error) {
	rec, err := t.ensure(ctx)
	if err != nil {
		return serviceca.Issued{}, err
	}
	ca, err := authority(rec)
	if err != nil {
		return serviceca.Issued{}, err
	}
	return ca.IssueClient(t.now().UTC())
}

// IssueInstance issues a server certificate for instance of service and
// records it, without its key, as issued by user. The returned key is the
// only copy.
func (t *Trust) IssueInstance(ctx context.Context, serviceID, instance, user string) (serviceca.Issued, error) {
	if serviceID == "" {
		return serviceca.Issued{}, errors.New("a service is required")
	}
	n, err := t.rows.certCount(ctx, serviceID)
	if err != nil {
		return serviceca.Issued{}, fmt.Errorf("count instance certificates: %w", err)
	}
	if n >= MaxPerService {
		return serviceca.Issued{}, ErrTooMany
	}
	rec, err := t.ensure(ctx)
	if err != nil {
		return serviceca.Issued{}, err
	}
	ca, err := authority(rec)
	if err != nil {
		return serviceca.Issued{}, err
	}
	now := t.now().UTC()
	issued, err := ca.IssueInstance(now, []string{instance})
	if err != nil {
		return serviceca.Issued{}, err
	}
	row := certRecord{Serial: issued.Serial.Text(16), ServiceID: serviceID, Instance: serviceca.HostOf(instance),
		Fingerprint: issued.Fingerprint, NotAfter: issued.NotAfter.UTC(), IssuedAt: now, IssuedBy: user}
	if err := t.rows.certInsert(ctx, &row); err != nil {
		return serviceca.Issued{}, fmt.Errorf("record instance certificate: %w", err)
	}
	return issued, nil
}

// List returns a page (from 0) of service's instance certificates, newest
// first, and how many there are.
func (t *Trust) List(ctx context.Context, serviceID string, page, pageSize int) ([]Instance, int, error) {
	if pageSize <= 0 || pageSize > MaxPageSize {
		pageSize = MaxPageSize
	}
	total, err := t.rows.certCount(ctx, serviceID)
	if err != nil {
		return nil, 0, fmt.Errorf("count instance certificates: %w", err)
	}
	recs, err := t.rows.certPage(ctx, serviceID, int64(pageSize), int64(max(page, 0)*pageSize))
	if err != nil {
		return nil, 0, fmt.Errorf("list instance certificates: %w", err)
	}
	out := make([]Instance, len(recs))
	for i, r := range recs {
		out[i] = instanceOf(r)
	}
	return out, int(total), nil
}

// Get returns one instance certificate.
func (t *Trust) Get(ctx context.Context, serial string) (Instance, error) {
	rec, ok, err := t.rows.certGet(ctx, serial)
	if err != nil {
		return Instance{}, fmt.Errorf("read instance certificate: %w", err)
	}
	if !ok {
		return Instance{}, ErrNotFound
	}
	return instanceOf(rec), nil
}

func instanceOf(r certRecord) Instance {
	in := Instance{Serial: r.Serial, ServiceID: r.ServiceID, Instance: r.Instance, Fingerprint: r.Fingerprint,
		NotAfter: r.NotAfter, IssuedAt: r.IssuedAt, IssuedBy: r.IssuedBy}
	if r.RevokedAt.Valid {
		in.RevokedAt = r.RevokedAt.V
	}
	return in
}

// Revoke revokes serial and re-signs the revocation list in the same
// transaction, with the CA row locked, so two replicas revoking at once
// cannot each sign a list that leaves out the other's revocation. Revoking a
// revoked certificate re-signs nothing and succeeds.
func (t *Trust) Revoke(ctx context.Context, serial string) (Instance, error) {
	var out Instance
	err := inTx(ctx, t.rows, func(r rows) error {
		rec, ok, err := r.certGet(ctx, serial)
		if err != nil {
			return err
		}
		if !ok {
			return ErrNotFound
		}
		if rec.RevokedAt.Valid {
			out = instanceOf(rec)
			return nil
		}
		now := t.now().UTC()
		if err := r.certRevoke(ctx, serial, now); err != nil {
			return err
		}
		rec.RevokedAt = runtime.Null[time.Time]{V: now, Valid: true}
		out = instanceOf(rec)
		return t.resign(ctx, r, now)
	})
	return out, err
}

// ResignIfDue re-signs the revocation list when it is within resignBefore of
// its next update, and reports whether it did. It never creates the CA.
func (t *Trust) ResignIfDue(ctx context.Context) (bool, error) {
	// Read without a lock first: every node asks every minute, and a write
	// transaction each time would hold SQLite's one writer for nothing.
	if rec, ok, err := t.rows.caGet(ctx, false); err != nil || !ok || !t.due(rec) {
		return false, err
	}
	done := false
	err := inTx(ctx, t.rows, func(r rows) error {
		rec, ok, err := r.caGet(ctx, true)
		if err != nil || !ok {
			return err
		}
		if !t.due(rec) {
			return nil // another node re-signed it first
		}
		done = true
		return t.resign(ctx, r, t.now().UTC())
	})
	return done, err
}

// due reports whether rec's list is within resignBefore of its next update.
func (t *Trust) due(rec caRecord) bool {
	return !rec.CrlNextUpdate.Valid || rec.CrlNextUpdate.V.Sub(t.now().UTC()) <= resignBefore
}

// resign signs a new list from every revoked, unexpired certificate, with
// the CA row locked for update.
func (t *Trust) resign(ctx context.Context, r rows, now time.Time) error {
	rec, ok, err := r.caGet(ctx, true)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("service CA: there is no CA to sign the revocation list")
	}
	revoked, err := r.revoked(ctx, now, maxRevoked+1)
	if err != nil {
		return err
	}
	if len(revoked) > maxRevoked {
		return ErrTooManyRevoked
	}
	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	for _, c := range revoked {
		serial, ok := new(big.Int).SetString(c.Serial, 16)
		if !ok {
			return fmt.Errorf("instance certificate serial %q is not hexadecimal", c.Serial)
		}
		entries = append(entries, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: c.RevokedAt.V})
	}
	ca, err := authority(rec)
	if err != nil {
		return err
	}
	number := rec.CrlNumber + 1
	crlPEM, err := ca.RevocationList(now, number, entries)
	if err != nil {
		return err
	}
	return r.caSetCRL(ctx, crlPEM, number, now.Add(serviceca.CRLLifetime), now)
}
