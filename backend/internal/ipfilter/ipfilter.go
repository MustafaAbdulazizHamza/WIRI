// Package ipfilter decides whether an IP is "external" and therefore worth
// looking up. Private (RFC1918), loopback, and other non-routable addresses are
// excluded per the WIRI absolute rule.
package ipfilter

import "net"

// IsExternal reports whether raw is a valid, publicly-routable IP address.
// It returns false for anything unparsable, private (10/8, 172.16/12,
// 192.168/16), loopback (127/8, ::1), link-local, multicast, or unspecified.
func IsExternal(raw string) bool {
	ip := net.ParseIP(raw)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	return true
}

// FilterExternal returns the subset of ips that are external, de-duplicated,
// preserving first-seen order.
func FilterExternal(ips []string) []string {
	seen := make(map[string]struct{}, len(ips))
	var out []string
	for _, ip := range ips {
		if !IsExternal(ip) {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	return out
}
