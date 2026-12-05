// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package model

import (
	"time"

	"github.com/gsoultan/storm/v2"
)

// APIToken is a row of api_tokens, created by migration 67. The secret itself
// is never stored: TokenHash is its SHA-256, and Hint is the last few
// characters a person needs to tell two tokens apart.
type APIToken struct {
	ID         string
	Name       string
	TokenHash  string
	Hint       string
	Scopes     string
	CreatedBy  string
	CreatedAt  time.Time
	LastUsedAt *time.Time
	ExpiresAt  *time.Time
}

// Schema states what the Go types cannot: the table name, the defaults, the
// unique hash under the name PostgreSQL gave it, and that the timestamps carry
// no zone, which is how migration 67 declared them.
func (m *APIToken) Schema(t *storm.Table) {
	t.Name("api_tokens")
	t.PrimaryKey(&m.ID)
	t.Col(&m.Hint).Default("''")
	t.Col(&m.Scopes).Default("''")
	t.Col(&m.CreatedBy).Default("''")
	t.Col(&m.CreatedAt).WithoutTimeZone()
	t.Col(&m.LastUsedAt).WithoutTimeZone()
	t.Col(&m.ExpiresAt).WithoutTimeZone()
	t.UniqueNamed("api_tokens_token_hash_key", &m.TokenHash)
}
