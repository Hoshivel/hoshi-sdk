// Package netpolicy classifies IP addresses against public-destination and
// cloud-metadata policies using only the Go standard library.
//
// It unwraps IPv4-mapped IPv6 addresses and inspects embedded IPv4 destinations
// inside IPv6 transition prefixes (NAT64, 6to4, Teredo, IPv4-compatible,
// IPv4-translated, and ISATAP) before evaluating explicit allow-lists so that
// cloud metadata and hard-blocked ranges cannot be bypassed via wrapping.
package netpolicy

import (
	"fmt"
	"net/netip"
)

// Verdict classifies an IP address against the public-destination policy.
type Verdict uint8

const (
	// Allowed reports that the destination passes the policy.
	Allowed Verdict = iota
	// Invalid reports a zero or zone-scoped IP address.
	Invalid
	// Metadata reports a well-known cloud metadata target (direct or embedded).
	Metadata
	// HardBlocked reports a range that can never be overridden by AllowedCIDRs.
	HardBlocked
	// NonPublic reports a private, loopback, documentation, transition, or
	// reserved destination not matched by AllowedCIDRs.
	NonPublic
)

// String returns a stable lowercase name for v.
func (v Verdict) String() string {
	switch v {
	case Allowed:
		return "allowed"
	case Invalid:
		return "invalid"
	case Metadata:
		return "metadata"
	case HardBlocked:
		return "hard_blocked"
	case NonPublic:
		return "non_public"
	default:
		return fmt.Sprintf("verdict(%d)", uint8(v))
	}
}

// Options configures Evaluate and Check.
//
// The zero value enforces a strict public-internet policy: documentation
// prefixes and IPv6 transition prefixes (NAT64, 6to4, Teredo) are rejected, and
// only globally routable unicast addresses pass.
type Options struct {
	// AllowedCIDRs permits explicit NonPublic destinations (such as approved
	// private or loopback ranges). Entries are matched only against the outer
	// unmapped address after metadata, hard-blocked, and embedded-IPv4 checks,
	// so neither an IPv4 entry nor a broad IPv6 transition prefix can leak into
	// private or metadata IPv4 wrappers.
	AllowedCIDRs []netip.Prefix

	// AllowDocumentation excludes RFC 5737 TEST-NET IPv4 ranges and RFC 3849 /
	// RFC 9637 IPv6 documentation space from NonPublic.
	AllowDocumentation bool

	// AllowTransitionIPv6 permits well-known NAT64 (64:ff9b::/96), 6to4
	// (2002::/16), and Teredo (2001::/32) when every embedded IPv4 address is
	// itself allowed. Local-use NAT64 (64:ff9b:1::/48) and deprecated ::/96 and
	// ::ffff:0:0:0/96 remain HardBlocked regardless.
	AllowTransitionIPv6 bool
}

var (
	blockedPrefixes = mustPrefixes(
		"0.0.0.0/8",      // RFC 1122 "this network" / unspecified space
		"100.64.0.0/10",  // RFC 6598 shared address space (CGNAT)
		"169.254.0.0/16", // RFC 3927 IPv4 link-local
		"192.0.0.0/24",   // RFC 6890 IETF protocol assignments
		"192.88.99.0/24", // RFC 7526 deprecated 6to4 relay anycast
		"198.18.0.0/15",  // RFC 2544 benchmarking
		"240.0.0.0/4",    // reserved / limited broadcast
		"100::/64",       // RFC 6666 discard-only
		"3ffe::/16",      // deprecated 6bone
		"5f00::/8",       // deprecated 6bone
		"fc00::/7",       // RFC 4193 unique-local
		"fe80::/10",      // RFC 4291 IPv6 link-local
		"fec0::/10",      // deprecated IPv6 site-local
	)

	documentationPrefixes = mustPrefixes(
		"192.0.2.0/24",    // RFC 5737 TEST-NET-1
		"198.51.100.0/24", // RFC 5737 TEST-NET-2
		"203.0.113.0/24",  // RFC 5737 TEST-NET-3
		"2001:db8::/32",   // RFC 3849 IPv6 documentation
		"3fff::/20",       // RFC 9637 IPv6 documentation
	)

	metadataAddresses = mustAddresses(
		"169.254.169.254",    // AWS, GCP, Azure, Oracle, DigitalOcean, OpenStack IMDS
		"169.254.170.2",      // AWS ECS task credentials
		"100.100.100.200",    // Alibaba Cloud metadata
		"168.63.129.16",      // Azure virtual platform IP / WireServer
		"192.0.0.192",        // Oracle Cloud metadata
		"fd00:ec2::254",      // AWS IPv6 metadata
		"fd00:c1::a9fe:a9fe", // Oracle Cloud IPv6-only VNIC metadata
		"fd20:ce::254",       // GCP IPv6 metadata
	)

	prefixGlobalUnicastV6 = netip.MustParsePrefix("2000::/3")
	prefixIETFProtocolV6  = netip.MustParsePrefix("2001::/23")
	prefixNAT64WellKnown  = netip.MustParsePrefix("64:ff9b::/96")
	prefixNAT64Local      = netip.MustParsePrefix("64:ff9b:1::/48")
	prefix6to4            = netip.MustParsePrefix("2002::/16")
	prefixIPv4Compatible  = netip.MustParsePrefix("::/96")
	prefixIPv4Translated  = netip.MustParsePrefix("::ffff:0:0:0/96")
	prefixTeredo          = netip.MustParsePrefix("2001::/32")
)

// Evaluate checks address against metadata, hard-blocked, embedded-IPv4 IPv6
// transition, explicit allow-list, and non-public rules.
func Evaluate(address netip.Addr, opts Options) (Verdict, string) {
	if !address.IsValid() || address.Zone() != "" {
		return Invalid, "is not a valid unscoped IP address"
	}
	address = address.Unmap()

	if isMetadata(address) {
		return Metadata, "is a metadata address"
	}
	if isHardBlocked(address) {
		return HardBlocked, "is not public and cannot be allowed"
	}

	var embedded []netip.Addr
	var forbidden bool
	var forbiddenReason string
	if address.Is6() && !address.IsLoopback() && !address.IsUnspecified() {
		embedded, forbidden, forbiddenReason = inspectEmbeddedIPv4(address)
		for _, v4 := range embedded {
			if isMetadata(v4) {
				return Metadata, fmt.Sprintf("embeds metadata address %s", v4)
			}
		}
		for _, v4 := range embedded {
			if isHardBlocked(v4) {
				return HardBlocked, fmt.Sprintf("embeds non-public IPv4 address %s and cannot be allowed", v4)
			}
		}
		if forbidden {
			return HardBlocked, forbiddenReason
		}
		for _, v4 := range embedded {
			if isNonPublic(v4, opts) {
				return NonPublic, fmt.Sprintf("embeds non-public IPv4 address %s", v4)
			}
		}
	}

	for _, prefix := range opts.AllowedCIDRs {
		if prefix.Contains(address) {
			return Allowed, ""
		}
	}

	if isNonPublic(address, opts) {
		return NonPublic, "is not public"
	}
	return Allowed, ""
}

// Check returns nil if address is allowed by Evaluate(address, opts), or a
// descriptive error otherwise.
func Check(address netip.Addr, opts Options) error {
	verdict, reason := Evaluate(address, opts)
	if verdict == Allowed {
		return nil
	}
	return fmt.Errorf("address %s %s", address, reason)
}

// CheckPublic enforces the strict public-internet policy with no allow-list,
// documentation, or IPv6 transition exceptions.
func CheckPublic(address netip.Addr) error {
	return Check(address, Options{})
}

// IsMetadata reports whether address is a well-known cloud metadata target or
// embeds one inside an IPv6 transition or ISATAP address.
func IsMetadata(address netip.Addr) bool {
	if !address.IsValid() {
		return false
	}
	a := address.WithZone("").Unmap()
	if isMetadata(a) {
		return true
	}
	if a.Is6() && !a.IsLoopback() && !a.IsUnspecified() {
		embedded, _, _ := inspectEmbeddedIPv4(a)
		for _, v4 := range embedded {
			if isMetadata(v4) {
				return true
			}
		}
	}
	return false
}

func inspectEmbeddedIPv4(address netip.Addr) (embedded []netip.Addr, forbidden bool, reason string) {
	b := address.As16()
	isTeredo := false
	switch {
	case prefixNAT64WellKnown.Contains(address):
		embedded = append(embedded, netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
	case prefixNAT64Local.Contains(address):
		// RFC 8215 local-use NAT64 allows variable NSP lengths, so embedded IPv4
		// bytes cannot be unambiguously extracted without network state.
		forbidden = true
		reason = "uses local-use NAT64 prefix 64:ff9b:1::/48 and cannot be allowed"
	case prefix6to4.Contains(address):
		embedded = append(embedded, netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}))
	case prefixIPv4Compatible.Contains(address):
		// :: and ::1 are excluded by callers so IPv6 loopback remains usable
		// under explicit allow-lists; all other ::/96 addresses are deprecated.
		embedded = append(embedded, netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
		forbidden = true
		reason = "uses deprecated IPv4-compatible prefix ::/96 and cannot be allowed"
	case prefixIPv4Translated.Contains(address):
		embedded = append(embedded, netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
		forbidden = true
		reason = "uses deprecated IPv4-translated prefix ::ffff:0:0:0/96 and cannot be allowed"
	case prefixTeredo.Contains(address):
		// RFC 4380 Teredo embeds the Teredo server IPv4 in bytes 4..7 and the
		// bitwise-inverted client IPv4 in bytes 12..15; validate both.
		isTeredo = true
		client := netip.AddrFrom4([4]byte{b[12] ^ 0xff, b[13] ^ 0xff, b[14] ^ 0xff, b[15] ^ 0xff})
		server := netip.AddrFrom4([4]byte{b[4], b[5], b[6], b[7]})
		embedded = append(embedded, client, server)
	}

	// RFC 5214 ISATAP embeds an IPv4 address in the low 32 bits of an interface
	// identifier whose upper 32 bits are 0000:5efe or 0200:5efe. Masking b[8]
	// with 0xfc intentionally ignores both the u and g bits (matching 0000, 0100,
	// 0200, and 0300) for fail-closed defense. Checked independently of
	// prefix6to4 so a 6to4 address carrying an ISATAP IID validates both, while
	// excluding Teredo where bytes 8..11 hold flags and an obfuscated UDP port
	// and bytes 12..15 are bitwise-inverted.
	if !isTeredo && (b[8]&0xfc) == 0 && b[9] == 0x00 && b[10] == 0x5e && b[11] == 0xfe {
		embedded = append(embedded, netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
	}

	return embedded, forbidden, reason
}

func isMetadata(address netip.Addr) bool {
	address = address.Unmap()
	for _, metadata := range metadataAddresses {
		if address == metadata {
			return true
		}
	}
	return false
}

// isHardBlocked rejects ranges that may never be overridden by AllowedCIDRs.
// Note that netip.Addr.IsGlobalUnicast returns true for 240.0.0.0/4 (except
// 255.255.255.255) and IPv6 addresses outside 2000::/3; those are classified
// as NonPublic by isNonPublic.
func isHardBlocked(address netip.Addr) bool {
	return address.IsUnspecified() ||
		address.IsLinkLocalUnicast() ||
		address.IsLinkLocalMulticast() ||
		address.IsMulticast() ||
		(!address.IsGlobalUnicast() && !address.IsLoopback())
}

func isNonPublic(address netip.Addr, opts Options) bool {
	if address.IsLoopback() || address.IsPrivate() || inPrefixes(address, blockedPrefixes) {
		return true
	}
	if !opts.AllowDocumentation && inPrefixes(address, documentationPrefixes) {
		return true
	}
	if address.Is6() {
		if prefixTeredo.Contains(address) {
			return !opts.AllowTransitionIPv6
		}
		if prefixIETFProtocolV6.Contains(address) {
			return true
		}
		if prefix6to4.Contains(address) {
			return !opts.AllowTransitionIPv6
		}
		if !prefixGlobalUnicastV6.Contains(address) {
			if prefixNAT64WellKnown.Contains(address) {
				return !opts.AllowTransitionIPv6
			}
			return true
		}
	}
	return false
}

func inPrefixes(address netip.Addr, prefixes []netip.Prefix) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func mustPrefixes(values ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(values))
	for i, value := range values {
		out[i] = netip.MustParsePrefix(value)
	}
	return out
}

func mustAddresses(values ...string) []netip.Addr {
	out := make([]netip.Addr, len(values))
	for i, value := range values {
		out[i] = netip.MustParseAddr(value)
	}
	return out
}
