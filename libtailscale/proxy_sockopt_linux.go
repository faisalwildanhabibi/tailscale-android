// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package libtailscale

import (
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	soOriginalDst     = 80 // SO_ORIGINAL_DST from <linux/netfilter_ipv4.h>
	ip6tSoOriginalDst = 80 // IP6T_SO_ORIGINAL_DST from <linux/netfilter_ipv6/ip6_tables.h>
)

// applySocketMark ORs mask onto the socket's existing SO_MARK so netd's netId
// and policy-routing bits in the lower 21 bits remain intact.
func applySocketMark(fd int, mask int32) error {
	if mask == 0 {
		return nil
	}
	cur, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK)
	if err != nil {
		return err
	}
	return syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, cur|int(mask))
}

// originalDst extracts the pre-NAT destination address from a redirected TCP
// socket using SO_ORIGINAL_DST (IPv4) or IP6T_SO_ORIGINAL_DST (IPv6).
func originalDst(conn net.Conn) (netip.AddrPort, error) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("connection does not implement syscall.Conn")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}

	var dst netip.AddrPort
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		if info, err := unix.GetsockoptIPv6MTUInfo(int(fd), unix.SOL_IP, soOriginalDst); err == nil {
			rsa := (*unix.RawSockaddrAny)(unsafePointer(&info.Addr))
			if ap, ok := parseRawSockaddrAny(rsa); ok {
				dst = ap
				return
			}
		}
		if info6, err := unix.GetsockoptIPv6MTUInfo(int(fd), unix.SOL_IPV6, ip6tSoOriginalDst); err == nil {
			rsa6 := (*unix.RawSockaddrAny)(unsafePointer(&info6.Addr))
			if ap, ok := parseRawSockaddrAny(rsa6); ok {
				dst = ap
				return
			}
		} else {
			sockErr = err
		}
	}); err != nil {
		return netip.AddrPort{}, err
	}
	if !dst.IsValid() {
		if sockErr != nil {
			return netip.AddrPort{}, fmt.Errorf("originalDst: %w", sockErr)
		}
		return netip.AddrPort{}, fmt.Errorf("originalDst: unavailable")
	}
	return dst, nil
}

func parseRawSockaddrAny(rsa *unix.RawSockaddrAny) (netip.AddrPort, bool) {
	switch rsa.Addr.Family {
	case unix.AF_INET:
		sa := (*unix.RawSockaddrInet4)(unsafePointer(rsa))
		port := uint16(sa.Port<<8) | uint16(sa.Port>>8)
		return netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), port), true
	case unix.AF_INET6:
		sa := (*unix.RawSockaddrInet6)(unsafePointer(rsa))
		port := uint16(sa.Port<<8) | uint16(sa.Port>>8)
		return netip.AddrPortFrom(netip.AddrFrom16(sa.Addr), port), true
	default:
		return netip.AddrPort{}, false
	}
}
