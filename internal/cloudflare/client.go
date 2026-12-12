// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Package cloudflare is the small slice of Cloudflare's v4 API that publishing
// an app needs: verifying a token, finding the zone that holds a host, issuing
// an Origin CA certificate and keeping one DNS record (ADR 0115).
//
// It is hand-written rather than built on cloudflare-go because gateon calls
// six endpoints, and the SDK would add a large dependency tree to a binary
// whose size and supply chain are budgets (ADR 0115, alternatives).
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

// BaseURL is the only host the client talks to. It is fixed, not
// configurable, so a stored setting can never point the API token at another
// server.
const BaseURL = "https://api.cloudflare.com/client/v4"

const (
	// requestTimeout bounds every call; Cloudflare's API answers well inside it.
	requestTimeout = 10 * time.Second
	// maxResponseBytes caps what is read from one response, so a misbehaving
	// upstream cannot grow gateon's heap.
	maxResponseBytes = 1 << 20
)

// ErrNoToken is returned when a call is made without an API token.
var ErrNoToken = errors.New("cloudflare: no API token configured")

// ErrRateLimited is returned when Cloudflare answers 429.
var ErrRateLimited = errors.New("cloudflare: rate limited, try again in a few minutes")

// APIError is a failure Cloudflare reported in its response envelope. Its
// text is Cloudflare's own message and never contains the token.
type APIError struct {
	Status int
	Code   int
	Text   string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("cloudflare: %s (code %d, HTTP %d)", e.Text, e.Code, e.Status)
}

// Client calls Cloudflare's API with one API token. It is safe for
// concurrent use.
type Client struct {
	token   string
	baseURL string
	http    *http.Client
}

// New returns a client for token. The token is never logged or returned.
func New(token string) *Client {
	return &Client{
		token:   strings.TrimSpace(token),
		baseURL: BaseURL,
		http:    &http.Client{Timeout: requestTimeout},
	}
}

// NewWithHTTPClient is New with the HTTP client the calls are made with. The
// base URL stays fixed; tests use it to route the calls to a fake server.
func NewWithHTTPClient(token string, hc *http.Client) *Client {
	c := New(token)
	c.http = hc
	return c
}

type envelope struct {
	Success bool            `json:"success"`
	Errors  []apiMessage    `json:"errors"`
	Result  json.RawMessage `json:"result"`
}

type apiMessage struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// call is one API request. body, when non-nil, is sent as JSON; out, when
// non-nil, receives the envelope's result.
type call struct {
	method string
	path   string
	body   any
	out    any
}

func (c *Client) do(ctx context.Context, cl call) error {
	if c.token == "" {
		return ErrNoToken
	}
	req, err := c.newRequest(ctx, cl)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("cloudflare: %s %s: %w", cl.method, cl.path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return ErrRateLimited
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("cloudflare: reading response: %w", err)
	}
	if len(raw) > maxResponseBytes {
		return errors.New("cloudflare: response larger than 1 MiB")
	}
	return decode(resp.StatusCode, raw, cl.out)
}

func (c *Client) newRequest(ctx context.Context, cl call) (*http.Request, error) {
	var body io.Reader
	if cl.body != nil {
		b, err := json.Marshal(cl.body)
		if err != nil {
			return nil, fmt.Errorf("cloudflare: encoding request: %w", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, cl.method, c.baseURL+cl.path, body)
	if err != nil {
		return nil, fmt.Errorf("cloudflare: building request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

func decode(status int, raw []byte, out any) error {
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("cloudflare: unexpected response (HTTP %d)", status)
	}
	if !env.Success || status >= http.StatusBadRequest {
		apiErr := &APIError{Status: status, Text: "request failed"}
		if len(env.Errors) > 0 {
			apiErr.Code = env.Errors[0].Code
			apiErr.Text = env.Errors[0].Message
		}
		return apiErr
	}
	if out == nil || len(env.Result) == 0 {
		return nil
	}
	if err := json.Unmarshal(env.Result, out); err != nil {
		return fmt.Errorf("cloudflare: decoding result: %w", err)
	}
	return nil
}

// FromConfig returns a client for cfg's token, or nil when none is saved.
func FromConfig(cfg *gateonv1.CloudflareConfig) *Client {
	if strings.TrimSpace(cfg.GetApiToken()) == "" {
		return nil
	}
	return New(cfg.GetApiToken())
}
