// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

//go:build !linux

package libtailscale

import (
	"fmt"
	"net"
	"net/netip"
)

func applySocketMark(_ int, _ int32) error {
	return nil
}

func originalDst(_ net.Conn) (netip.AddrPort, error) {
	return netip.AddrPort{}, fmt.Errorf("SO_ORIGINAL_DST is only supported on Linux/Android")
}
