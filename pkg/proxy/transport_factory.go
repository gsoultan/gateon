// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/gsoultan/gateon/internal/config"
	"github.com/gsoultan/gateon/internal/httputil"
	"github.com/gsoultan/gateon/internal/logger"
	"github.com/gsoultan/gateon/internal/mgmtaddr"
	"github.com/gsoultan/gateon/internal/request"
	gateonv1 "github.com/gsoultan/gateon/proto/gateon/v1"
)

const clientRemoteAddrContextKey contextKey = 1

// healthCheckTransportKey is the cache key of the shared health-check
// transport, which is not bound to any particular target.
const healthCheckTransportKey = "__healthcheck"

// backendResponseHeaderTimeout is how long an HTTP/1 backend has to answer a
// request once it has been sent, an upgrade request included.
const backendResponseHeaderTimeout = time.Minute

// backendDialer opens every TCP connection the proxy makes to a backend: the
// HTTP/1 and HTTP/2 transports, h2c, the PROXY-protocol path, the WebSocket
// tunnel and the health checks. Its timeouts are http.DefaultTransport's.
// Control refuses a connection to this gateway's own management listener
// (ADR 0052) or to a cloud instance metadata service (ADR 0077): checked on the address being connected to, after the name is
// resolved, so a target that resolves here only after it was saved is refused
// too. A net.Dialer is safe for concurrent use, so one serves them all.
var backendDialer = &net.Dialer{
	Timeout:   30 * time.Second,
	KeepAlive: 30 * time.Second,
	Control:   mgmtaddr.Control,
}

// h2NextProto is the ALPN name of HTTP/2 over TLS.
const h2NextProto = "h2"

// Ping settings for the HTTP/2 backend transports: a connection that has read
// nothing for h2SendPingTimeout is pinged, and closed if the ping is not
// answered within h2PingTimeout, so a backend that vanished without a FIN
// does not hold requests until the kernel gives up on it.
const (
	h2SendPingTimeout = 30 * time.Second
	h2PingTimeout     = 15 * time.Second
)

// h2DialTLS returns the HTTP/2-over-TLS transport's dial: backendDialer, then
// the TLS handshake offering only h2, then the check that the server agreed
// to speak HTTP/2. A backend configured as h2 that answers in HTTP/1 is an
// error rather than a silent downgrade.
func h2DialTLS(cfg *tls.Config) func(ctx context.Context, network, addr string) (net.Conn, error) {
	cfg = cfg.Clone()
	if cfg == nil {
		cfg = &tls.Config{}
	}
	cfg.NextProtos = []string{h2NextProto}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := tls.Dialer{NetDialer: backendDialer, Config: cfg}
		c, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		tc, ok := c.(*tls.Conn)
		if !ok || tc.ConnectionState().NegotiatedProtocol != h2NextProto {
			_ = c.Close()
			return nil, fmt.Errorf("http2: backend %s did not negotiate %s", addr, h2NextProto)
		}
		return c, nil
	}
}

// newH2Transport is the transport for an h2 or h2c backend: net/http's own
// HTTP/2 client, speaking only HTTP/2. h2c uses prior knowledge over plain
// TCP; h2 dials through h2DialTLS.
func newH2Transport(tlsCfg *tls.Config, cleartext bool) *http.Transport {
	protocols := new(http.Protocols)
	t := &http.Transport{
		Protocols: protocols,
		HTTP2:     &http.HTTP2Config{SendPingTimeout: h2SendPingTimeout, PingTimeout: h2PingTimeout},
	}
	if cleartext {
		protocols.SetUnencryptedHTTP2(true)
		t.DialContext = backendDialer.DialContext
		return t
	}
	protocols.SetHTTP2(true)
	t.TLSClientConfig = tlsCfg
	t.DialTLSContext = h2DialTLS(tlsCfg)
	return t
}

type backendTransportFactory struct {
	tlsConfig        *tls.Config
	transportConfig  *TransportConfig
	identitySelector *tlsClientIdentitySelector
	cache            sync.Map
}

func newBackendTransportFactory(tlsConfig *tls.Config, transportConfig *TransportConfig, identitySelector *tlsClientIdentitySelector) *backendTransportFactory {
	return &backendTransportFactory{
		tlsConfig:        tlsConfig,
		transportConfig:  transportConfig,
		identitySelector: identitySelector,
	}
}

func (f *backendTransportFactory) HealthCheckTransport() http.RoundTripper {
	if v, ok := f.cache.Load(healthCheckTransportKey); ok {
		return v.(http.RoundTripper)
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = backendDialer.DialContext
	// A clone, never the factory's own config: net/http edits a Transport's
	// TLSClientConfig in place when it sets up HTTP/2, and every other backend
	// transport is cloned from f.tlsConfig concurrently.
	t.TLSClientConfig = f.tlsConfig.Clone()
	if v, loaded := f.cache.LoadOrStore(healthCheckTransportKey, t); loaded {
		return v.(http.RoundTripper)
	}
	return t
}

func (f *backendTransportFactory) TransportFor(state *targetState, req *http.Request) http.RoundTripper {
	if state == nil {
		return f.HealthCheckTransport()
	}

	selectedIdentity := (*tlsClientIdentity)(nil)
	if f.identitySelector != nil {
		selectedIdentity = f.identitySelector.Select(req)
	}

	// Fast path: use cached transport in targetState if no client cert identity is selected
	if selectedIdentity == nil {
		if v := state.transport.Load(); v != nil {
			if container, ok := v.(*transportContainer); ok {
				return container.p
			}
		}
	}

	cacheKey := state.transportKey
	if selectedIdentity != nil {
		cacheKey += selectedIdentity.cacheKey
	}

	if v, ok := f.cache.Load(cacheKey); ok {
		rt := v.(http.RoundTripper)
		if selectedIdentity == nil {
			state.transport.Store(&transportContainer{p: rt})
		}
		return rt
	}

	rt := f.buildTransport(state, selectedIdentity)
	if v, loaded := f.cache.LoadOrStore(cacheKey, rt); loaded {
		rt = v.(http.RoundTripper)
		if selectedIdentity == nil {
			state.transport.Store(&transportContainer{p: rt})
		}
		return rt
	}

	if selectedIdentity == nil {
		state.transport.Store(&transportContainer{p: rt})
	}
	return rt
}

func (f *backendTransportFactory) Close() {
	if f == nil {
		return
	}
	f.cache.Range(func(_, value any) bool {
		closeTransport(value)
		return true
	})
}

// PruneExcept closes and evicts cached transports whose target is no longer
// part of the active target set. Service discovery replaces targets over time
// and, without pruning, every retired backend would keep its transport and
// idle connections alive for the lifetime of the process.
func (f *backendTransportFactory) PruneExcept(activeURLs map[string]struct{}) {
	if f == nil {
		return
	}
	f.cache.Range(func(key, value any) bool {
		k, ok := key.(string)
		if !ok || k == healthCheckTransportKey {
			return true
		}
		if _, active := activeURLs[targetURLFromTransportKey(k)]; active {
			return true
		}
		f.cache.Delete(key)
		closeTransport(value)
		return true
	})
}

// targetURLFromTransportKey extracts the raw target URL from a cache key built
// by newTargetStateWithProxy ("<scheme>|<transportScheme>|<rawURL>[|...]").
func targetURLFromTransportKey(key string) string {
	parts := strings.Split(key, "|")
	if len(parts) < 3 {
		return ""
	}
	return parts[2]
}

func closeTransport(value any) {
	if c, ok := value.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
	if c, ok := value.(interface{ Close() error }); ok {
		_ = c.Close()
	}
}

func (f *backendTransportFactory) buildTransport(state *targetState, selectedIdentity *tlsClientIdentity) http.RoundTripper {
	if state == nil {
		return f.HealthCheckTransport()
	}

	scheme := strings.ToLower(state.transportScheme)
	if scheme == "" && state.parsedURL != nil {
		scheme = strings.ToLower(state.parsedURL.Scheme)
	}

	tlsCfg := cloneTLSConfigWithIdentity(f.tlsConfig, selectedIdentity)

	proxyProtocolEnabled := state.proxyProtocolEnabled
	if proxyProtocolEnabled && (scheme == "h2" || scheme == "h2c" || scheme == "h3") {
		logger.L.LogWarn("proxy protocol is only supported for HTTP/1 backends; disabling for this target",
			"target", state.url,
			"scheme", scheme)
		proxyProtocolEnabled = false
	}

	switch scheme {
	case "h3":
		return &http3.Transport{TLSClientConfig: tlsCfg}
	case "h2c":
		return newH2Transport(nil, true)
	case "h2":
		return newH2Transport(tlsCfg, false)
	default:
		t := http.DefaultTransport.(*http.Transport).Clone()
		tc := f.transportConfig
		if tc == nil {
			tc = &TransportConfig{}
		}
		t.MaxIdleConns = tc.maxIdleConns()
		t.MaxIdleConnsPerHost = tc.maxIdleConnsPerHost()
		t.IdleConnTimeout = tc.idleConnTimeout()
		t.ResponseHeaderTimeout = backendResponseHeaderTimeout
		t.ExpectContinueTimeout = 1 * time.Second
		t.ForceAttemptHTTP2 = !proxyProtocolEnabled
		t.TLSClientConfig = tlsCfg
		t.DialContext = backendDialer.DialContext

		if proxyProtocolEnabled {
			t.DisableKeepAlives = true
			t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := backendDialer.DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				if err := writeProxyHeaderByAddr(conn, clientRemoteAddrFromContext(ctx), conn.RemoteAddr(), state.proxyProtocolVersion); err != nil {
					_ = conn.Close()
					return nil, err
				}
				return conn, nil
			}
		}

		// Keep-alives stay on for a per-request identity. Each identity has a
		// transport of its own (TransportFor keys the cache by it), so a pooled
		// connection only ever carries the certificate it was opened with.
		// Turning them off made every request to such a backend a new TCP
		// connection and a full mutual-TLS handshake.
		return t
	}
}

type targetBoundRoundTripper struct {
	state   *targetState
	factory *backendTransportFactory
}

func (t *targetBoundRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	// Normalize schemes for the underlying transport.
	// The HTTP/2 transports don't understand "h2c" or "h2"; they expect "http" or "https".
	// http3.Transport expects "https".
	originalScheme := req.URL.Scheme
	switch originalScheme {
	case "h2c":
		req.URL.Scheme = "http"
	case "h2", "h3":
		req.URL.Scheme = "https"
	}
	resp, err := t.factory.TransportFor(t.state, req).RoundTrip(req)
	// Restore original scheme to avoid side effects if the request is reused
	req.URL.Scheme = originalScheme
	return resp, err
}

type tlsClientIdentity struct {
	id string
	// cacheKey tells this identity's transports apart from every other
	// identity's. It is the identity's position, not its id: an id is the
	// operator's to leave empty or repeat, and two identities that shared a key
	// shared a transport, which presented whichever certificate was built
	// first for both.
	cacheKey         string
	certificate      tls.Certificate
	matchHosts       []string
	matchHeader      string
	matchHeaderValue string
}

type tlsClientIdentitySelector struct {
	strategy   gateonv1.TlsClientCertSelectionStrategy
	identities []tlsClientIdentity
	// headers are the distinct match headers of a BY_HEADER selector, nil for
	// any other strategy. See ProxyHandler.ClientIdentityHeaders.
	headers []string
}

// newTLSClientIdentitySelector loads cfg's per-request client identities. A
// disabled config yields none: CreateTLSClientConfig already drops the static
// certificate when Enabled is false, and the identities used to ignore the
// flag, so switching backend TLS off in the dashboard left the gateway
// presenting every identity it had been given.
func newTLSClientIdentitySelector(cfg *gateonv1.TlsClientConfig) (*tlsClientIdentitySelector, error) {
	if cfg == nil || !cfg.Enabled || len(cfg.CertIdentities) == 0 {
		return nil, nil
	}

	selector := &tlsClientIdentitySelector{strategy: cfg.CertSelectionStrategy}
	var combinedErr error
	for _, item := range cfg.CertIdentities {
		if item.CertFile == "" || item.KeyFile == "" {
			continue
		}
		certFile := config.ResolvePath(item.CertFile)
		keyFile := config.ResolvePath(item.KeyFile)
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			combinedErr = errors.Join(combinedErr, fmt.Errorf("failed to load tls client identity %q: %w", item.Id, err))
			continue
		}

		hosts := make([]string, 0, len(item.MatchHosts))
		for _, host := range item.MatchHosts {
			norm := normalizeHostForMatch(host)
			if norm != "" {
				hosts = append(hosts, norm)
			}
		}

		selector.identities = append(selector.identities, tlsClientIdentity{
			id:               item.Id,
			cacheKey:         "|cert:" + strconv.Itoa(len(selector.identities)),
			certificate:      cert,
			matchHosts:       hosts,
			matchHeader:      http.CanonicalHeaderKey(item.MatchHeader),
			matchHeaderValue: item.MatchHeaderValue,
		})
	}

	if len(selector.identities) == 0 {
		return nil, combinedErr
	}
	if selector.strategy == gateonv1.TlsClientCertSelectionStrategy_TLS_CLIENT_CERT_SELECTION_STRATEGY_BY_HEADER {
		for _, item := range selector.identities {
			if item.matchHeader != "" && !slices.Contains(selector.headers, item.matchHeader) {
				selector.headers = append(selector.headers, item.matchHeader)
			}
		}
	}

	return selector, combinedErr
}

// Select chooses the identity for req, which is either the outbound request
// or, for a protocol upgrade, the inbound one after the route's middlewares.
//
// Neither source is the client's to steer. BY_HOST chooses by the host the
// request was routed on, so the identity is the one for the route whose
// policy the request just passed. BY_HEADER reads headers the route chain
// has already removed the client's copies of (ADR-0014), so only the route's
// own middlewares can have set them.
func (s *tlsClientIdentitySelector) Select(req *http.Request) *tlsClientIdentity {
	if s == nil || req == nil {
		return nil
	}

	switch s.strategy {
	case gateonv1.TlsClientCertSelectionStrategy_TLS_CLIENT_CERT_SELECTION_STRATEGY_BY_HOST:
		host := normalizeHostForMatch(routedHost(req))
		if host == "" {
			return nil
		}
		for i := range s.identities {
			if slices.Contains(s.identities[i].matchHosts, host) {
				return &s.identities[i]
			}
		}
	case gateonv1.TlsClientCertSelectionStrategy_TLS_CLIENT_CERT_SELECTION_STRATEGY_BY_HEADER:
		for i := range s.identities {
			item := &s.identities[i]
			if item.matchHeader == "" {
				continue
			}
			hv := req.Header.Get(item.matchHeader)
			if hv == "" {
				continue
			}
			if item.matchHeaderValue == "" || hv == item.matchHeaderValue {
				return item
			}
		}
	}

	return nil
}

// routedHost is the host the router matched req on, which the entrypoint
// records port-stripped in the request state. It is not read from a header:
// X-Forwarded-Host is the client's to write, and an outbound request's Host is
// the backend's own address. The two used to be the source and the fallback.
func routedHost(req *http.Request) string {
	if rs := request.GetRequestState(req); rs != nil {
		return rs.StrippedHost
	}
	return ""
}

func cloneTLSConfigWithIdentity(base *tls.Config, selectedIdentity *tlsClientIdentity) *tls.Config {
	// Fail secure: default to a verifying config when no base is supplied.
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if base != nil {
		cfg = base.Clone()
	}
	if selectedIdentity != nil {
		cfg.Certificates = []tls.Certificate{selectedIdentity.certificate}
		// The static pair is presented through GetClientCertificate, which
		// crypto/tls prefers over Certificates; the chosen identity wins only
		// once it is cleared.
		cfg.GetClientCertificate = nil
	}
	return cfg
}

// withClientRemoteAddr carries the peer address (with its port) to the
// PROXY-protocol dialer on the outbound request's context only.
//
// It used to write the address into the shared RequestState instead, to save
// the context allocation. That field is the one the entrypoint middleware
// memoises the trust-resolved client IP in and the one request.GetClientIP
// returns first, so every reader after the proxy -- WAF telemetry, tracing --
// saw "ip:port" for the rest of the request. The allocation is confined to
// PROXY-protocol targets, which already dial per request.
func withClientRemoteAddr(ctx context.Context, remoteAddr string) context.Context {
	if remoteAddr == "" {
		return ctx
	}
	return context.WithValue(ctx, clientRemoteAddrContextKey, remoteAddr)
}

func clientRemoteAddrFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(clientRemoteAddrContextKey).(string); ok && v != "" {
		return v
	}
	if rs, ok := ctx.Value(request.RequestStateContextKey{}).(*request.RequestState); ok {
		return rs.ClientRemoteAddr
	}
	return ""
}

type proxyBuffer struct {
	data []byte
}

var proxyBufferPool = sync.Pool{
	New: func() any {
		return &proxyBuffer{data: make([]byte, 0, 128)}
	},
}

func normalizeHostForMatch(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "" {
		return ""
	}
	host = httputil.StripPort(host)
	return strings.Trim(host, "[]")
}

func writeProxyHeaderByAddr(conn net.Conn, clientRemoteAddr string, backendAddr net.Addr, version gateonv1.ProxyProtocolVersion) error {
	srcIP, srcPort, srcOK := parseTCPAddr(clientRemoteAddr)
	dstIP, dstPort, dstOK := parseTCPAddrFromNetAddr(backendAddr)
	return writeProxyHeader(conn, srcIP, srcPort, srcOK, dstIP, dstPort, dstOK, version)
}

func writeProxyHeader(conn net.Conn, srcIP net.IP, srcPort uint16, srcOK bool, dstIP net.IP, dstPort uint16, dstOK bool, version gateonv1.ProxyProtocolVersion) error {
	if conn == nil {
		return fmt.Errorf("nil connection")
	}

	if version == gateonv1.ProxyProtocolVersion_PROXY_PROTOCOL_VERSION_UNSPECIFIED {
		version = gateonv1.ProxyProtocolVersion_PROXY_PROTOCOL_VERSION_V1
	}

	switch version {
	case gateonv1.ProxyProtocolVersion_PROXY_PROTOCOL_VERSION_V2:
		return writeProxyHeaderV2(conn, srcIP, srcPort, srcOK, dstIP, dstPort, dstOK)
	default:
		return writeProxyHeaderV1(conn, srcIP, srcPort, srcOK, dstIP, dstPort, dstOK)
	}
}

func writeProxyHeaderV1(conn net.Conn, srcIP net.IP, srcPort uint16, srcOK bool, dstIP net.IP, dstPort uint16, dstOK bool) error {
	if !srcOK || !dstOK {
		_, err := conn.Write([]byte("PROXY UNKNOWN\r\n"))
		return err
	}

	family := "TCP4"
	srcAddr, _ := netip.AddrFromSlice(srcIP)
	srcAddr = srcAddr.Unmap()
	dstAddr, _ := netip.AddrFromSlice(dstIP)
	dstAddr = dstAddr.Unmap()
	if !srcAddr.Is4() || !dstAddr.Is4() {
		family = "TCP6"
	}

	pb := proxyBufferPool.Get().(*proxyBuffer)
	defer proxyBufferPool.Put(pb)

	pb.data = pb.data[:0]
	pb.data = append(pb.data, "PROXY "...)
	pb.data = append(pb.data, family...)
	pb.data = append(pb.data, ' ')
	pb.data = srcAddr.AppendTo(pb.data)
	pb.data = append(pb.data, ' ')
	pb.data = dstAddr.AppendTo(pb.data)
	pb.data = append(pb.data, ' ')
	pb.data = strconv.AppendUint(pb.data, uint64(srcPort), 10)
	pb.data = append(pb.data, ' ')
	pb.data = strconv.AppendUint(pb.data, uint64(dstPort), 10)
	pb.data = append(pb.data, "\r\n"...)

	_, err := conn.Write(pb.data)
	return err
}

func writeProxyHeaderV2(conn net.Conn, srcIP net.IP, srcPort uint16, srcOK bool, dstIP net.IP, dstPort uint16, dstOK bool) error {
	const (
		verCommandProxy = 0x21
		familyUnspec    = 0x00
		familyTCPv4     = 0x11
		familyTCPv6     = 0x21
	)

	sig := [12]byte{0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a}
	family := byte(familyUnspec)
	payloadLen := uint16(0)

	var header [52]byte // 16 bytes header + 36 bytes for IPv6 + ports
	copy(header[0:12], sig[:])
	header[12] = verCommandProxy

	if srcOK && dstOK {
		if src4, dst4 := srcIP.To4(), dstIP.To4(); src4 != nil && dst4 != nil {
			family = familyTCPv4
			payloadLen = 12
			copy(header[16:20], src4)
			copy(header[20:24], dst4)
			binary.BigEndian.PutUint16(header[24:26], srcPort)
			binary.BigEndian.PutUint16(header[26:28], dstPort)
		} else {
			src16 := srcIP.To16()
			dst16 := dstIP.To16()
			if src16 != nil && dst16 != nil {
				family = familyTCPv6
				payloadLen = 36
				copy(header[16:32], src16)
				copy(header[32:48], dst16)
				binary.BigEndian.PutUint16(header[48:50], srcPort)
				binary.BigEndian.PutUint16(header[50:52], dstPort)
			}
		}
	}

	header[13] = family
	binary.BigEndian.PutUint16(header[14:16], payloadLen)
	_, err := conn.Write(header[:16+payloadLen])
	return err
}

func parseTCPAddr(raw string) (net.IP, uint16, bool) {
	if raw == "" {
		return nil, 0, false
	}

	var host, port string
	if last := strings.LastIndexByte(raw, ':'); last != -1 && !strings.HasSuffix(raw, "]") {
		host = raw[:last]
		port = raw[last+1:]
	} else {
		host = raw
	}

	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return nil, 0, false
	}

	if port == "" {
		return ip, 0, true
	}

	// Optimization: try numeric port first to avoid expensive net.LookupPort
	if p, err := strconv.ParseUint(port, 10, 16); err == nil {
		return ip, uint16(p), true
	}

	portNum, err := net.LookupPort("tcp", port)
	if err != nil {
		return nil, 0, false
	}

	return ip, uint16(portNum), true
}

func parseTCPAddrFromNetAddr(addr net.Addr) (net.IP, uint16, bool) {
	if addr == nil {
		return nil, 0, false
	}
	if tcp, ok := addr.(*net.TCPAddr); ok {
		return tcp.IP, uint16(tcp.Port), true
	}
	return parseTCPAddr(addr.String())
}
