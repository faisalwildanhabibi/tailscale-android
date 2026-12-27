// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package libtailscale

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/net/dns"
)

func TestValidateLoopbackAddr(t *testing.T) {
	if _, err := validateLoopbackAddr("127.0.0.1:1055"); err != nil {
		t.Fatalf("expected 127.0.0.1:1055 valid, got %v", err)
	}
	if _, err := validateLoopbackAddr("[::1]:1055"); err != nil {
		t.Fatalf("expected [::1]:1055 valid, got %v", err)
	}
	for _, bad := range []string{"0.0.0.0:1055", "[::]:1055", "192.168.1.10:1055", "not-an-addr"} {
		if _, err := validateLoopbackAddr(bad); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}

func TestProxyPortConflictReturnsError(t *testing.T) {
	busyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen busy: %v", err)
	}
	defer busyLn.Close()

	srv := newProxyServer(nil, func(ctx context.Context, network, addr string) (net.Conn, error) {
		return net.Dial(network, addr)
	}, nil, nil, nil)

	if _, err := srv.Start(proxyConfig{ListenAddr: busyLn.Addr().String()}); err == nil {
		_ = srv.Stop()
		t.Fatalf("expected port conflict error")
	}
}

func TestProxyMuxHTTPConnectAuthAndBoundedStop(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	srv := newProxyServer(nil, func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}, nil, nil, nil)

	listenAddr, err := srv.Start(proxyConfig{
		ListenAddr: "127.0.0.1:0",
		AuthUser:   "alice",
		AuthPass:   "secret",
	})
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer srv.Stop()

	// Unauthenticated HTTP proxy request should fail with 407.
	proxyURL, _ := url.Parse("http://" + listenAddr)
	unauthClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	if resp, err := unauthClient.Get("http://" + echoLn.Addr().String() + "/"); err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("expected 407, got %d", resp.StatusCode)
		}
	}

	// SOCKS5 greeting byte (0x05) with no-auth when auth is enabled should be rejected (0xFF).
	sc, err := net.Dial("tcp", listenAddr)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00})
	var reply [2]byte
	if _, err := io.ReadFull(sc, reply[:]); err != nil {
		_ = sc.Close()
		t.Fatalf("read socks5 reply: %v", err)
	}
	_ = sc.Close()
	if reply[0] != 0x05 || reply[1] != 0xFF {
		t.Fatalf("expected SOCKS5 auth rejection [5 255], got %v", reply)
	}

	// Stop() must complete within bounded timeout even if called cleanly.
	start := time.Now()
	if err := srv.Stop(); err != nil {
		t.Fatalf("stop failed: %v", err)
	}
	if time.Since(start) > proxyShutdownTimeout+500*time.Millisecond {
		t.Fatalf("shutdown exceeded bound: %v", time.Since(start))
	}
}

func TestDNSUDPTruncationAndCacheInvalidation(t *testing.T) {
	var qBuilder dnsmessage.Builder
	qHdr := dnsmessage.Header{ID: 0x1234, RecursionDesired: true}
	b := dnsmessage.NewBuilder(nil, qHdr)
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName("example.com."),
		Type:  dnsmessage.TypeTXT,
		Class: dnsmessage.ClassINET,
	})
	qBytes, err := b.Finish()
	if err != nil {
		t.Fatalf("build query: %v", err)
	}
	_ = qBuilder

	bigResp := make([]byte, 700)
	copy(bigResp, qBytes)
	bigResp[2] |= 0x80 // QR=1

	trunc := truncateUDPResponseIfNeeded(qBytes, bigResp)
	if len(trunc) > maxUDPDNSPayload {
		t.Fatalf("truncated response too large: %d", len(trunc))
	}
	if trunc[2]&0x02 == 0 {
		t.Fatalf("expected TC=1 bit set on truncated UDP response")
	}

	// Verify cache invalidation clears entries.
	srv := newProxyServer(nil, nil, nil, func() (dns.OSConfig, error) {
		return dns.OSConfig{Nameservers: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}, nil
	}, nil)
	srv.dnsCache["example.com.|1|1"] = dnsCacheEntry{
		resp:      []byte{0x12, 0x34, 0x81, 0x80},
		expiresAt: time.Now().Add(time.Minute),
	}
	srv.InvalidateDNSCache()
	srv.dnsCacheMu.RLock()
	n := len(srv.dnsCache)
	srv.dnsCacheMu.RUnlock()
	if n != 0 {
		t.Fatalf("expected dnsCache cleared, got %d entries", n)
	}
	_ = binary.BigEndian
}
