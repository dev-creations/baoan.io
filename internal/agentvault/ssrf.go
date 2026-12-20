package agentvault

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
	"time"
)

var ErrSSRFBlocked = errors.New("blocked upstream connection to private or link-local IP (SSRF protection)")

var (
	blockedCIDRs  []*net.IPNet
	metadataCIDRs []*net.IPNet
)

func init() {
	cidrs := []string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16", // Cloud metadata (AWS/GCP/Azure) & link-local
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"240.0.0.0/4",
		"::/128",
		"::1/128",
		"64:ff9b::/96",   // NAT64 well-known prefix
		"64:ff9b:1::/48", // NAT64 local-use prefix
		"100::/64",       // Discard-Only
		"fc00::/7",
		"fe80::/10",
	}
	for _, c := range cidrs {
		if _, ipNet, err := net.ParseCIDR(c); err == nil {
			blockedCIDRs = append(blockedCIDRs, ipNet)
		}
	}

	meta := []string{
		"0.0.0.0/8",
		"169.254.0.0/16",
		"::/128",
		"fe80::/10",
	}
	for _, c := range meta {
		if _, ipNet, err := net.ParseCIDR(c); err == nil {
			metadataCIDRs = append(metadataCIDRs, ipNet)
		}
	}
}

// IsMetadataIP returns true for cloud metadata / link-local / unspecified addresses
// that should always be blocked even when private LAN access is enabled.
func IsMetadataIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	for _, n := range metadataCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func IsBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, n := range blockedCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// CheckHostSSRF resolves host and validates every returned IP against SSRF rules.
func CheckHostSSRF(ctx context.Context, host string, allowPrivate bool) error {
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return ErrSSRFBlocked
	}
	if ip := net.ParseIP(host); ip != nil {
		if IsMetadataIP(ip) || (!allowPrivate && IsBlockedIP(ip)) {
			return fmt.Errorf("%w: %s", ErrSSRFBlocked, ip.String())
		}
		return nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return fmt.Errorf("resolve host %q: %w", host, err)
	}
	if len(ips) == 0 {
		return ErrSSRFBlocked
	}
	for _, ia := range ips {
		if IsMetadataIP(ia.IP) || (!allowPrivate && IsBlockedIP(ia.IP)) {
			return fmt.Errorf("%w: %s", ErrSSRFBlocked, ia.IP.String())
		}
	}
	return nil
}

// NewSafeDialContext enforces SSRF protection right before establishing the TCP socket
// (after DNS resolution, preventing DNS rebinding attacks).
// Cloud metadata and link-local addresses are always blocked even when allowPrivate is true.
func NewSafeDialContext(allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	dialer.Control = func(network, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return ErrSSRFBlocked
		}
		ip := net.ParseIP(host)
		if IsMetadataIP(ip) {
			return fmt.Errorf("%w: %s", ErrSSRFBlocked, host)
		}
		if !allowPrivate && IsBlockedIP(ip) {
			return fmt.Errorf("%w: %s", ErrSSRFBlocked, host)
		}
		return nil
	}
	return dialer.DialContext
}
