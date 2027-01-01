// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package wardeon

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"

	wardeonv1 "github.com/gsoultan/gateon/proto/wardeon/v1"
	"github.com/gsoultan/gateon/proto/wardeon/v1/wardeonv1connect"
)

// Every wait on the hub has its own bound, set here rather than inherited
// from net/http's zero values, which wait forever.
const (
	dialTimeout           = 5 * time.Second
	tlsHandshakeTimeout   = 5 * time.Second
	responseHeaderTimeout = 10 * time.Second
	pushTimeout           = 15 * time.Second
	idleConnTimeout       = 90 * time.Second
	// One worker sends one batch at a time, so two connections is one in
	// use and one spare for a reconnect.
	maxConnsPerHost = 2
	// A PushResponse is two varints; anything larger is not the hub.
	maxResponseBytes = 64 << 10
)

// hub is a client for one configured hub: its URL, token and sender name.
// A changed setting builds a new one, so nothing here is mutated after
// construction and the worker may use it without a lock.
type hub struct {
	url       string
	sender    string
	token     string
	client    wardeonv1connect.IngestServiceClient
	transport *http.Transport
}

func newHub(s Settings) *hub {
	tr := &http.Transport{
		Proxy:       http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext,
		// The hub is rustls, which speaks 1.3; nothing in between needs less.
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS13},
		TLSHandshakeTimeout:   tlsHandshakeTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
		IdleConnTimeout:       idleConnTimeout,
		MaxIdleConnsPerHost:   maxConnsPerHost,
		MaxConnsPerHost:       maxConnsPerHost,
		ForceAttemptHTTP2:     true,
	}
	hc := &http.Client{
		Transport: tr,
		Timeout:   pushTimeout,
		// A redirect would carry the bearer token to a host nobody
		// configured. The hub never redirects; treat one as a failure.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	// Binary protobuf over the Connect protocol: the hub has no JSON mapping
	// for Push, and Connect unary works over HTTP/1.1 and HTTP/2 alike.
	client := wardeonv1connect.NewIngestServiceClient(hc, strings.TrimRight(s.URL, "/"),
		connect.WithReadMaxBytes(maxResponseBytes),
		connect.WithSendMaxBytes(maxBatchBytes*2),
	)
	return &hub{url: s.URL, sender: s.Sender, token: s.Token, client: client, transport: tr}
}

// push sends one batch. The hub takes a batch whole or refuses it whole.
func (h *hub) push(ctx context.Context, events []*wardeonv1.Event) error {
	req := connect.NewRequest(&wardeonv1.PushRequest{Sender: h.sender, Events: events})
	if h.token != "" {
		req.Header().Set("Authorization", "Bearer "+h.token)
	}
	_, err := h.client.Push(ctx, req)
	return err
}

// same reports whether h was built from s.
func (h *hub) same(s Settings) bool {
	return h != nil && h.url == s.URL && h.token == s.Token && h.sender == s.Sender
}

func (h *hub) close() {
	if h != nil {
		h.transport.CloseIdleConnections()
	}
}
