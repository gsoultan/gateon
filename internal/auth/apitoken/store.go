// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package apitoken

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gsoultan/gateon/internal/db/stormdb"
	"github.com/gsoultan/storm/v2/runtime"
)

// record is a row of api_tokens: the fields of each generated Row, in the
// same order and of the same types, so a Row converts to one and back.
type record struct {
	ID         string
	Name       string
	TokenHash  string
	Hint       string
	Scopes     string
	CreatedBy  string
	CreatedAt  time.Time
	LastUsedAt runtime.Null[time.Time]
	ExpiresAt  runtime.Null[time.Time]
}

// rows is the table, through the code storm generated for one dialect.
type rows interface {
	count(ctx context.Context) (int64, error)
	insert(ctx context.Context, rec *record) error
	page(ctx context.Context, limit, offset int64) ([]record, error)
	byHash(ctx context.Context, hash string) (record, bool, error)
	// remove is runtime.ErrNoRow when there is no such token.
	remove(ctx context.Context, id string) error
	touch(ctx context.Context, id string, at time.Time) error
}

// touchEvery is how often a token's last use is written: a scrape every
// fifteen seconds would otherwise be a write every fifteen seconds.
const touchEvery = time.Minute

// Store keeps tokens in the management database.
type Store struct {
	rows rows
	now  func() time.Time

	// touched is when each token's last use was last written. Keyed by token
	// id, which only a stored token has, and cleared past MaxActive*4 entries,
	// so it is bounded by the table, not by anything a caller sends.
	mu      sync.Mutex
	touched map[string]time.Time
}

// NewStore keeps tokens in database, whose schema db.Migrate has brought to
// migration 73 or later.
func NewStore(database *stormdb.DB) *Store {
	var r rows = sqliteRows{ex: database}
	if database.Postgres {
		r = pgRows{ex: database}
	}
	return &Store{rows: r, now: time.Now, touched: map[string]time.Time{}}
}

// SetClock replaces the clock, for tests.
func (s *Store) SetClock(now func() time.Time) { s.now = now }

// CreateParams describe a token to issue.
type CreateParams struct {
	Name      string
	Scopes    []string
	CreatedBy string
	TTLDays   int
}

// Create issues a token and returns it with its secret, which is not kept.
func (s *Store) Create(ctx context.Context, p CreateParams) (Token, string, error) {
	tok, err := s.validate(p)
	if err != nil {
		return Token{}, "", err
	}
	n, err := s.rows.count(ctx)
	if err != nil {
		return Token{}, "", fmt.Errorf("count api tokens: %w", err)
	}
	if n >= MaxActive {
		return Token{}, "", ErrTooMany
	}
	secret, hash, err := newSecret()
	if err != nil {
		return Token{}, "", err
	}
	tok.Hint = hintOf(secret)
	rec := record{ID: tok.ID, Name: tok.Name, TokenHash: hash, Hint: tok.Hint,
		Scopes: joinScopes(tok.Scopes), CreatedBy: tok.CreatedBy, CreatedAt: tok.CreatedAt,
		ExpiresAt: runtime.Null[time.Time]{V: tok.ExpiresAt, Valid: !tok.ExpiresAt.IsZero()}}
	if err := s.rows.insert(ctx, &rec); err != nil {
		return Token{}, "", fmt.Errorf("store api token: %w", err)
	}
	return tok, secret, nil
}

// validate turns p into the token it describes, or refuses it.
func (s *Store) validate(p CreateParams) (Token, error) {
	name := strings.TrimSpace(p.Name)
	if name == "" || len(name) > MaxNameLength {
		return Token{}, fmt.Errorf("%w: a name of 1 to %d characters is required", ErrBadRequest, MaxNameLength)
	}
	scopes, ok := ParseScopes(p.Scopes)
	if !ok {
		return Token{}, fmt.Errorf("%w: scopes must be one or more of %s", ErrBadRequest, joinScopes(Scopes))
	}
	if p.TTLDays < 0 || p.TTLDays > MaxTTLDays {
		return Token{}, fmt.Errorf("%w: ttl_days must be 0 (no expiry) to %d", ErrBadRequest, MaxTTLDays)
	}
	now := s.now().UTC().Truncate(time.Second)
	tok := Token{ID: uuid.NewString(), Name: name, Scopes: scopes, CreatedBy: p.CreatedBy, CreatedAt: now}
	if p.TTLDays > 0 {
		tok.ExpiresAt = now.Add(time.Duration(p.TTLDays) * 24 * time.Hour)
	}
	return tok, nil
}

// List returns a page of tokens, newest first, and how many there are.
func (s *Store) List(ctx context.Context, page, pageSize int) ([]Token, int, error) {
	if pageSize <= 0 || pageSize > MaxActive {
		pageSize = MaxActive
	}
	page = max(page, 0)
	total, err := s.rows.count(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("count api tokens: %w", err)
	}
	recs, err := s.rows.page(ctx, int64(pageSize), int64(page*pageSize))
	if err != nil {
		return nil, 0, fmt.Errorf("list api tokens: %w", err)
	}
	out := make([]Token, len(recs))
	for i := range recs {
		out[i] = tokenOf(&recs[i])
	}
	return out, int(total), nil
}

// Revoke deletes token id. It stops working at once: Verify reads the table.
func (s *Store) Revoke(ctx context.Context, id string) error {
	if err := s.rows.remove(ctx, id); errors.Is(err, runtime.ErrNoRow) {
		return ErrNotFound
	} else if err != nil {
		return fmt.Errorf("revoke api token: %w", err)
	}
	s.mu.Lock()
	delete(s.touched, id)
	s.mu.Unlock()
	return nil
}

// Verify returns the token secret is, if it exists, has not expired and
// carries scope, and records its use. Every refusal is ErrInvalid.
func (s *Store) Verify(ctx context.Context, secret string, scope Scope) (Token, error) {
	if !LooksLikeToken(secret) {
		return Token{}, ErrInvalid
	}
	rec, ok, err := s.rows.byHash(ctx, hashOf(secret))
	if err != nil {
		return Token{}, fmt.Errorf("look up api token: %w", err)
	}
	if !ok {
		return Token{}, ErrInvalid
	}
	tok := tokenOf(&rec)
	now := s.now()
	if tok.Expired(now) || !tok.Allows(scope) {
		return Token{}, ErrInvalid
	}
	s.touch(ctx, tok.ID, now)
	return tok, nil
}

// touch writes id's last use, at most once per touchEvery. A failed write is
// not a refusal: the scrape was authorised either way.
func (s *Store) touch(ctx context.Context, id string, now time.Time) {
	s.mu.Lock()
	if last, ok := s.touched[id]; ok && now.Sub(last) < touchEvery {
		s.mu.Unlock()
		return
	}
	if len(s.touched) >= MaxActive*4 {
		clear(s.touched)
	}
	s.touched[id] = now
	s.mu.Unlock()
	_ = s.rows.touch(ctx, id, now.UTC().Truncate(time.Minute))
}

// tokenOf is the token rec stores. The hash stays behind: nothing outside
// this file has a use for it.
func tokenOf(rec *record) Token {
	t := Token{ID: rec.ID, Name: rec.Name, Hint: rec.Hint, Scopes: splitScopes(rec.Scopes),
		CreatedBy: rec.CreatedBy, CreatedAt: rec.CreatedAt}
	if rec.LastUsedAt.Valid {
		t.LastUsedAt = rec.LastUsedAt.V
	}
	if rec.ExpiresAt.Valid {
		t.ExpiresAt = rec.ExpiresAt.V
	}
	return t
}
