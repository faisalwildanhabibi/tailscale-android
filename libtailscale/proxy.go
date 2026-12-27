// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package libtailscale

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/net/dns"
	"tailscale.com/net/proxymux"
	"tailscale.com/net/socks5"
	"tailscale.com/types/logger"
)

const (
	// TunnelModeVPN is the default Android VpnService mode (no root required).
	TunnelModeVPN int32 = 0
	// TunnelModeProxy is the root-gated userspace local proxy mode.
	TunnelModeProxy int32 = 1

	// defaultProxyFwmarkMask uses bit 30, well above netd's bits 0..20 (netId,
	// explicitlySelected, protectedFromVpn, permission, uidBillingDone).
	defaultProxyFwmarkMask int32 = 0x40000000

	proxyShutdownTimeout = 2 * time.Second
	dnsCacheTTL          = 30 * time.Second
	maxUDPDNSPayload     = 512
)

type proxyConfig struct {
	ListenAddr string
	TransAddr  string
	DNSAddr    string
	FwmarkMask int32
	AuthUser   string
	AuthPass   string
}

type proxyRequest struct {
	service ProxyService
	cfg     proxyConfig
}

type dnsCacheEntry struct {
	resp      []byte
	expiresAt time.Time
}

type proxyServer struct {
	logf        logger.Logf
	dialer      func(ctx context.Context, network, addr string) (net.Conn, error)
	dnsManager  *dns.Manager
	baseDNSFunc func() (dns.OSConfig, error)
	protectDial func(fd int) error

	mu          sync.Mutex
	running     bool
	listenAddr  string
	listeners   []io.Closer
	httpSrv     *http.Server
	wg          sync.WaitGroup
	activeMu    sync.Mutex
	activeConns map[net.Conn]struct{}

	dnsCacheMu sync.RWMutex
	dnsCache   map[string]dnsCacheEntry
}

func unsafePointer[T any](p *T) unsafe.Pointer {
	return unsafe.Pointer(p)
}

func newProxyServer(
	logf logger.Logf,
	dialer func(ctx context.Context, network, addr string) (net.Conn, error),
	dnsManager *dns.Manager,
	baseDNSFunc func() (dns.OSConfig, error),
	protectDial func(fd int) error,
) *proxyServer {
	if logf == nil {
		logf = logger.Discard
	}
	return &proxyServer{
		logf:        logf,
		dialer:      dialer,
		dnsManager:  dnsManager,
		baseDNSFunc: baseDNSFunc,
		protectDial: protectDial,
		activeConns: make(map[net.Conn]struct{}),
		dnsCache:    make(map[string]dnsCacheEntry),
	}
}

// validateLoopbackAddr ensures proxy listeners bind strictly to loopback
// addresses (127.0.0.1 or ::1) and never expose 0.0.0.0 or LAN interfaces.
func validateLoopbackAddr(raw string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(strings.TrimSpace(raw))
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("invalid proxy address %q: %w", raw, err)
	}
	if !ap.Addr().IsLoopback() {
		return netip.AddrPort{}, fmt.Errorf("proxy address %q must be loopback-only", raw)
	}
	return ap, nil
}

func (s *proxyServer) Start(cfg proxyConfig) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.running {
		return s.listenAddr, nil
	}

	ap, err := validateLoopbackAddr(cfg.ListenAddr)
	if err != nil {
		return "", err
	}

	ln, err := net.Listen("tcp", ap.String())
	if err != nil {
		return "", fmt.Errorf("proxy listen %s: %w", ap, err)
	}

	var opened []io.Closer
	opened = append(opened, ln)
	cleanupOnErr := func() {
		for _, c := range opened {
			_ = c.Close()
		}
	}

	var transLn net.Listener
	if strings.TrimSpace(cfg.TransAddr) != "" {
		tap, err := validateLoopbackAddr(cfg.TransAddr)
		if err != nil {
			cleanupOnErr()
			return "", err
		}
		transLn, err = net.Listen("tcp", tap.String())
		if err != nil {
			cleanupOnErr()
			return "", fmt.Errorf("transparent proxy listen %s: %w", tap, err)
		}
		opened = append(opened, transLn)
	}

	var dnsUDP net.PacketConn
	var dnsTCP net.Listener
	if strings.TrimSpace(cfg.DNSAddr) != "" {
		dap, err := validateLoopbackAddr(cfg.DNSAddr)
		if err != nil {
			cleanupOnErr()
			return "", err
		}
		dnsUDP, err = net.ListenPacket("udp", dap.String())
		if err != nil {
			cleanupOnErr()
			return "", fmt.Errorf("dns udp listen %s: %w", dap, err)
		}
		opened = append(opened, dnsUDP)

		dnsTCP, err = net.Listen("tcp", dap.String())
		if err != nil {
			cleanupOnErr()
			return "", fmt.Errorf("dns tcp listen %s: %w", dap, err)
		}
		opened = append(opened, dnsTCP)
	}

	socksLn, httpLn := proxymux.SplitSOCKSAndHTTP(ln)
	opened = append(opened, socksLn, httpLn)

	ss := &socks5.Server{
		Logf:     logger.WithPrefix(s.logf, "socks5: "),
		Dialer:   s.trackedDial,
		Username: cfg.AuthUser,
		Password: cfg.AuthPass,
	}
	hs := &http.Server{
		Handler:           s.httpProxyHandler(cfg.AuthUser, cfg.AuthPass),
		ReadHeaderTimeout: 15 * time.Second,
	}

	s.listeners = opened
	s.httpSrv = hs
	s.listenAddr = ln.Addr().String()
	s.running = true

	s.wg.Add(2)
	go func() {
		defer s.wg.Done()
		if err := ss.Serve(socksLn); err != nil && !errors.Is(err, net.ErrClosed) {
			s.logf("socks5 serve exited: %v", err)
		}
	}()
	go func() {
		defer s.wg.Done()
		if err := hs.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			s.logf("http proxy serve exited: %v", err)
		}
	}()

	if transLn != nil {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.serveTransparent(transLn)
		}()
	}

	if dnsUDP != nil && dnsTCP != nil {
		s.wg.Add(2)
		go func() {
			defer s.wg.Done()
			s.serveDNSUDP(dnsUDP)
		}()
		go func() {
			defer s.wg.Done()
			s.serveDNSTCP(dnsTCP)
		}()
	}

	return s.listenAddr, nil
}

// Stop performs a bounded shutdown (<= proxyShutdownTimeout) so ACTION_STOP_PROXY
// never hangs on long-lived keepalive or hijacked tunnels.
func (s *proxyServer) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	listeners := s.listeners
	s.listeners = nil
	hs := s.httpSrv
	s.httpSrv = nil
	s.listenAddr = ""
	s.mu.Unlock()

	for _, c := range listeners {
		_ = c.Close()
	}

	if hs != nil {
		ctx, cancel := context.WithTimeout(context.Background(), proxyShutdownTimeout)
		err := hs.Shutdown(ctx)
		cancel()
		if err != nil {
			_ = hs.Close()
		}
	}

	s.closeAllActiveConns()

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-time.After(proxyShutdownTimeout):
		return fmt.Errorf("proxy shutdown timed out after %v", proxyShutdownTimeout)
	}
}

func (s *proxyServer) InvalidateDNSCache() {
	s.dnsCacheMu.Lock()
	clear(s.dnsCache)
	s.dnsCacheMu.Unlock()
}

func (s *proxyServer) trackConn(c net.Conn) {
	s.activeMu.Lock()
	s.activeConns[c] = struct{}{}
	s.activeMu.Unlock()
}

func (s *proxyServer) untrackConn(c net.Conn) {
	s.activeMu.Lock()
	delete(s.activeConns, c)
	s.activeMu.Unlock()
}

func (s *proxyServer) closeAllActiveConns() {
	s.activeMu.Lock()
	conns := make([]net.Conn, 0, len(s.activeConns))
	for c := range s.activeConns {
		conns = append(conns, c)
	}
	s.activeMu.Unlock()

	now := time.Now()
	for _, c := range conns {
		_ = c.SetDeadline(now)
		_ = c.Close()
	}
}

func (s *proxyServer) trackedDial(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := s.dialer(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return &trackedConn{Conn: c, server: s}, nil
}

type trackedConn struct {
	net.Conn
	server *proxyServer
	once   sync.Once
}

func (tc *trackedConn) Close() error {
	tc.once.Do(func() {
		tc.server.untrackConn(tc.Conn)
	})
	return tc.Conn.Close()
}

func (s *proxyServer) httpProxyHandler(authUser, authPass string) http.Handler {
	rp := &httputil.ReverseProxy{
		Director: func(r *http.Request) {},
		Transport: &http.Transport{
			DialContext: s.trackedDial,
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !checkHTTPBasicAuth(r.Header.Get("Proxy-Authorization"), authUser, authPass) {
			w.Header().Set("Proxy-Authenticate", `Basic realm="Tailscale"`)
			http.Error(w, "Proxy authentication required", http.StatusProxyAuthRequired)
			return
		}
		r.Header.Del("Proxy-Authorization")

		if r.Method != http.MethodConnect {
			if strings.HasPrefix(r.RequestURI, "/") || r.RequestURI == "*" {
				http.Error(w, "bogus RequestURI; must be absolute URL or CONNECT", http.StatusBadRequest)
				return
			}
			rp.ServeHTTP(w, r)
			return
		}

		c, err := s.trackedDial(r.Context(), "tcp", r.RequestURI)
		if err != nil {
			w.Header().Set("Tailscale-Connect-Error", err.Error())
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		s.trackConn(c)
		defer c.Close()

		hijacker, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		cc, ccbuf, err := hijacker.Hijack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s.trackConn(cc)
		defer func() {
			s.untrackConn(cc)
			_ = cc.Close()
		}()

		if _, err := io.WriteString(cc, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
			return
		}

		var clientSrc io.Reader = ccbuf
		if ccbuf.Reader.Buffered() == 0 {
			clientSrc = cc
		}

		errc := make(chan error, 2)
		go func() {
			_, err := io.Copy(c, clientSrc)
			errc <- err
		}()
		go func() {
			_, err := io.Copy(cc, c)
			errc <- err
		}()
		<-errc
	})
}

func checkHTTPBasicAuth(headerVal, wantUser, wantPass string) bool {
	if wantUser == "" && wantPass == "" {
		return true
	}
	const prefix = "Basic "
	if !strings.HasPrefix(headerVal, prefix) {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(headerVal, prefix))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(decoded), ":")
	if !ok {
		return false
	}
	uMatch := subtle.ConstantTimeCompare([]byte(user), []byte(wantUser)) == 1
	pMatch := subtle.ConstantTimeCompare([]byte(pass), []byte(wantPass)) == 1
	return uMatch && pMatch
}

func (s *proxyServer) serveTransparent(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleTransparentConn(c)
		}()
	}
}

func (s *proxyServer) handleTransparentConn(cc net.Conn) {
	s.trackConn(cc)
	defer func() {
		s.untrackConn(cc)
		_ = cc.Close()
	}()

	origDst, err := originalDst(cc)
	if err != nil {
		s.logf("transparent originalDst failed: %v", err)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	rc, err := s.trackedDial(ctx, "tcp", origDst.String())
	cancel()
	if err != nil {
		return
	}
	s.trackConn(rc)
	defer rc.Close()

	errc := make(chan error, 2)
	go func() {
		_, err := io.Copy(rc, cc)
		errc <- err
	}()
	go func() {
		_, err := io.Copy(cc, rc)
		errc <- err
	}()
	<-errc
}

func (s *proxyServer) serveDNSUDP(pc net.PacketConn) {
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			resp, err := s.resolveDNS(ctx, pkt, "udp")
			if err != nil {
				return
			}
			resp = truncateUDPResponseIfNeeded(pkt, resp)
			_, _ = pc.WriteTo(resp, addr)
		}()
	}
}

func (s *proxyServer) serveDNSTCP(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleDNSTCPConn(c)
		}()
	}
}

func (s *proxyServer) handleDNSTCPConn(c net.Conn) {
	s.trackConn(c)
	defer func() {
		s.untrackConn(c)
		_ = c.Close()
	}()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))

	var lenBuf [2]byte
	if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
		return
	}
	qLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if qLen == 0 || qLen > 65535 {
		return
	}
	q := make([]byte, qLen)
	if _, err := io.ReadFull(c, q); err != nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := s.resolveDNS(ctx, q, "tcp")
	if err != nil {
		return
	}
	if len(resp) > 65535 {
		return
	}
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
	_, _ = c.Write(lenBuf[:])
	_, _ = c.Write(resp)
}

func (s *proxyServer) resolveDNS(ctx context.Context, query []byte, family string) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil {
		return nil, err
	}
	q, err := p.Question()
	if err != nil {
		return nil, err
	}
	qName := strings.ToLower(q.Name.String())

	if s.dnsManager != nil && isTailnetDNSName(qName) {
		return s.dnsManager.Query(ctx, query, family, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 0))
	}

	cacheKey := fmt.Sprintf("%s|%d|%d", qName, q.Type, q.Class)
	s.dnsCacheMu.RLock()
	entry, ok := s.dnsCache[cacheKey]
	s.dnsCacheMu.RUnlock()
	if ok && time.Now().Before(entry.expiresAt) && len(entry.resp) >= 2 {
		out := append([]byte(nil), entry.resp...)
		binary.BigEndian.PutUint16(out[:2], hdr.ID)
		return out, nil
	}

	resp, err := s.forwardPublicDNS(ctx, query, family)
	if err != nil {
		// Fallback to DNSManager if available (e.g., split-DNS or corporate resolver).
		if s.dnsManager != nil {
			return s.dnsManager.Query(ctx, query, family, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 0))
		}
		return nil, err
	}

	if len(resp) >= 2 {
		cached := append([]byte(nil), resp...)
		s.dnsCacheMu.Lock()
		s.dnsCache[cacheKey] = dnsCacheEntry{resp: cached, expiresAt: time.Now().Add(dnsCacheTTL)}
		s.dnsCacheMu.Unlock()
	}
	return resp, nil
}

func isTailnetDNSName(qName string) bool {
	trimmed := strings.TrimSuffix(qName, ".")
	return strings.HasSuffix(trimmed, ".ts.net") || trimmed == "ts.net" || !strings.Contains(trimmed, ".")
}

func (s *proxyServer) forwardPublicDNS(ctx context.Context, query []byte, family string) ([]byte, error) {
	if s.baseDNSFunc == nil {
		return nil, fmt.Errorf("no base DNS config function")
	}
	cfg, err := s.baseDNSFunc()
	if err != nil || len(cfg.Nameservers) == 0 {
		return nil, fmt.Errorf("no upstream nameservers available")
	}

	netw := "udp"
	if family == "tcp" {
		netw = "tcp"
	}

	d := &net.Dialer{
		Timeout: 3 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			if s.protectDial == nil {
				return nil
			}
			var ctrlErr error
			if err := c.Control(func(fd uintptr) {
				ctrlErr = s.protectDial(int(fd))
			}); err != nil {
				return err
			}
			return ctrlErr
		},
	}

	var lastErr error
	for _, ns := range cfg.Nameservers {
		conn, err := d.DialContext(ctx, netw, netip.AddrPortFrom(ns, 53).String())
		if err != nil {
			lastErr = err
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if netw == "tcp" {
			var lenBuf [2]byte
			binary.BigEndian.PutUint16(lenBuf[:], uint16(len(query)))
			if _, err := conn.Write(lenBuf[:]); err != nil {
				_ = conn.Close()
				lastErr = err
				continue
			}
			if _, err := conn.Write(query); err != nil {
				_ = conn.Close()
				lastErr = err
				continue
			}
			if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
				_ = conn.Close()
				lastErr = err
				continue
			}
			rLen := int(binary.BigEndian.Uint16(lenBuf[:]))
			resp := make([]byte, rLen)
			if _, err := io.ReadFull(conn, resp); err != nil {
				_ = conn.Close()
				lastErr = err
				continue
			}
			_ = conn.Close()
			return resp, nil
		}

		if _, err := conn.Write(query); err != nil {
			_ = conn.Close()
			lastErr = err
			continue
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		_ = conn.Close()
		if err != nil {
			lastErr = err
			continue
		}
		return buf[:n], nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("upstream DNS failed")
	}
	return nil, lastErr
}

// truncateUDPResponseIfNeeded sets the DNS TC=1 (Truncated) bit when a UDP
// response exceeds the client's UDP payload budget so the client retries over TCP.
func truncateUDPResponseIfNeeded(query, resp []byte) []byte {
	budget := maxUDPDNSPayload
	if parsedBudget := ednsUDPPayloadSize(query); parsedBudget > budget {
		budget = parsedBudget
	}
	if len(resp) <= budget || len(resp) < 12 {
		return resp
	}
	// Strip answer/authority/additional sections down to header + question and set TC=1.
	var p dnsmessage.Parser
	hdr, err := p.Start(resp)
	if err != nil {
		out := append([]byte(nil), resp[:budget]...)
		out[2] |= 0x02 // TC bit
		return out
	}
	q, err := p.Question()
	if err != nil {
		out := append([]byte(nil), resp[:budget]...)
		out[2] |= 0x02
		return out
	}
	hdr.Response = true
	hdr.Truncated = true
	b := dnsmessage.NewBuilder(nil, hdr)
	_ = b.StartQuestions()
	_ = b.Question(q)
	truncated, err := b.Finish()
	if err != nil {
		out := append([]byte(nil), resp[:budget]...)
		out[2] |= 0x02
		return out
	}
	return truncated
}

func ednsUDPPayloadSize(pkt []byte) int {
	var p dnsmessage.Parser
	if _, err := p.Start(pkt); err != nil {
		return maxUDPDNSPayload
	}
	if err := p.SkipAllQuestions(); err != nil {
		return maxUDPDNSPayload
	}
	_ = p.SkipAllAnswers()
	_ = p.SkipAllAuthorities()
	for {
		h, err := p.AdditionalHeader()
		if err != nil {
			return maxUDPDNSPayload
		}
		if h.Type == dnsmessage.TypeOPT && int(h.Class) >= maxUDPDNSPayload {
			return int(h.Class)
		}
		if err := p.SkipAdditional(); err != nil {
			return maxUDPDNSPayload
		}
	}
}
