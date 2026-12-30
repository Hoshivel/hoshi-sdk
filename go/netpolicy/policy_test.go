package netpolicy

import (
	"net/netip"
	"strings"
	"testing"
)

func TestVerdictString(t *testing.T) {
	tests := []struct {
		v    Verdict
		want string
	}{
		{Allowed, "allowed"},
		{Invalid, "invalid"},
		{Metadata, "metadata"},
		{HardBlocked, "hard_blocked"},
		{NonPublic, "non_public"},
		{Verdict(99), "verdict(99)"},
	}
	for _, tc := range tests {
		if got := tc.v.String(); got != tc.want {
			t.Errorf("Verdict(%d).String() = %q, want %q", tc.v, got, tc.want)
		}
	}
}

func TestCheckPublicStrictDefaults(t *testing.T) {
	tests := []struct {
		name        string
		addr        string
		wantVerdict Verdict
		wantSubstr  string
	}{
		{"public IPv4", "1.1.1.1", Allowed, ""},
		{"public IPv4 8.8.8.8", "8.8.8.8", Allowed, ""},
		{"public IPv6", "2606:4700:4700::1111", Allowed, ""},
		{"IPv4-mapped public", "::ffff:1.1.1.1", Allowed, ""},

		// Cloud metadata addresses (direct & IPv4-mapped).
		{"IMDSv4", "169.254.169.254", Metadata, "metadata address"},
		{"AWS ECS metadata", "169.254.170.2", Metadata, "metadata address"},
		{"Alibaba metadata", "100.100.100.200", Metadata, "metadata address"},
		{"Azure WireServer", "168.63.129.16", Metadata, "metadata address"},
		{"Oracle metadata", "192.0.0.192", Metadata, "metadata address"},
		{"AWS IPv6 metadata", "fd00:ec2::254", Metadata, "metadata address"},
		{"Oracle IPv6 metadata", "fd00:c1::a9fe:a9fe", Metadata, "metadata address"},
		{"GCP IPv6 metadata", "fd20:ce::254", Metadata, "metadata address"},
		{"mapped Azure WireServer", "::ffff:168.63.129.16", Metadata, "metadata address"},
		{"mapped Oracle metadata", "::ffff:192.0.0.192", Metadata, "metadata address"},

		// Special-purpose, deprecated, and documentation ranges.
		{"unspecified IPv4", "0.0.0.0", HardBlocked, ""},
		{"this-network non-zero", "0.1.2.3", NonPublic, "not public"},
		{"loopback IPv4", "127.0.0.1", NonPublic, "not public"},
		{"RFC1918 10/8", "10.0.0.1", NonPublic, "not public"},
		{"RFC1918 172.16/12", "172.16.0.1", NonPublic, "not public"},
		{"RFC1918 192.168/16", "192.168.1.1", NonPublic, "not public"},
		{"CGNAT", "100.64.0.1", NonPublic, "not public"},
		{"IETF protocol IPv4", "192.0.0.1", NonPublic, "not public"},
		{"deprecated 6to4 relay", "192.88.99.1", NonPublic, "not public"},
		{"benchmarking IPv4", "198.18.0.1", NonPublic, "not public"},
		{"reserved IPv4", "240.0.0.1", NonPublic, "not public"},
		{"TEST-NET-1", "192.0.2.1", NonPublic, "not public"},
		{"TEST-NET-2", "198.51.100.1", NonPublic, "not public"},
		{"TEST-NET-3", "203.0.113.9", NonPublic, "not public"},
		{"IPv6 documentation", "2001:db8::1", NonPublic, "not public"},
		{"IPv6 documentation RFC 9637", "3fff::1", NonPublic, "not public"},
		{"IPv6 documentation RFC 9637 upper bound", "3fff:0fff:ffff:ffff:ffff:ffff:ffff:ffff", NonPublic, "not public"},
		{"IPv6 above RFC 9637", "3fff:1000::1", Allowed, ""},
		{"IPv6 discard-only", "100::1", NonPublic, "not public"},
		{"IPv6 deprecated site-local", "fec0::1", NonPublic, "not public"},
		{"IPv6 outside 2000::/3", "4000::1", NonPublic, "not public"},
		{"IPv6 IETF protocol 2001:2::/48", "2001:2::1", NonPublic, "not public"},
		{"IPv6 ORCHIDv2", "2001:20::1", NonPublic, "not public"},
		{"scoped link-local", "fe80::1%eth0", Invalid, "unscoped"},
		{"scoped mapped public", "::ffff:1.1.1.1%eth0", Invalid, "unscoped"},

		// IPv6 transition prefixes — strict mode rejects even public-looking suffixes.
		{"NAT64 metadata", "64:ff9b::a9fe:a9fe", Metadata, "169.254.169.254"},
		{"NAT64 Azure metadata", "64:ff9b::168.63.129.16", Metadata, "168.63.129.16"},
		{"NAT64 Oracle metadata", "64:ff9b::192.0.0.192", Metadata, "192.0.0.192"},
		{"NAT64 RFC1918", "64:ff9b::a00:1", NonPublic, "10.0.0.1"},
		{"NAT64 public rejected in strict", "64:ff9b::8.8.8.8", NonPublic, "not public"},
		{"NAT64 local-use", "64:ff9b:1::8.8.8.8", HardBlocked, "64:ff9b:1::/48"},
		{"6to4 metadata", "2002:a9fe:a9fe::1", Metadata, "169.254.169.254"},
		{"6to4 public rejected in strict", "2002:0808:0808::1", NonPublic, "not public"},
		{"IPv4-compatible loopback", "::7f00:1", HardBlocked, "::/96"},
		{"IPv4-compatible metadata", "::a9fe:a9fe", Metadata, "169.254.169.254"},
		{"IPv4-compatible public", "::8.8.8.8", HardBlocked, "::/96"},
		{"SIIT translated metadata", "::ffff:0:a9fe:a9fe", Metadata, "169.254.169.254"},
		{"SIIT translated public", "::ffff:0:8.8.8.8", HardBlocked, "::ffff:0:0:0/96"},
		{"Teredo client metadata", "2001:0:0808:0808:0:0:5601:5601", Metadata, "169.254.169.254"},
		{"Teredo server metadata", "2001:0:a9fe:a9fe:0:0:fefe:fefe", Metadata, "169.254.169.254"},
		{"Teredo public rejected in strict", "2001:0:0808:0808:0:0:fefe:fefe", NonPublic, "not public"},
		{"ISATAP u=0 metadata", "2606:4700::5efe:a9fe:a9fe", Metadata, "169.254.169.254"},
		{"ISATAP u=1 metadata", "2606:4700::200:5efe:168.63.129.16", Metadata, "168.63.129.16"},
		{"ISATAP loopback", "2606:4700::5efe:7f00:1", NonPublic, "127.0.0.1"},
		{"ISATAP RFC1918", "2606:4700::5efe:10.0.0.1", NonPublic, "10.0.0.1"},
		{"6to4 public with ISATAP metadata", "2002:0808:0808::5efe:a9fe:a9fe", Metadata, "169.254.169.254"},
		{"6to4 public with ISATAP public rejected in strict", "2002:0808:0808::5efe:8.8.8.8", NonPublic, "not public"},
		{"NAT64 embedded unspecified", "64:ff9b::", HardBlocked, "0.0.0.0"},
		{"NAT64 embedded broadcast", "64:ff9b::ffff:ffff", HardBlocked, "255.255.255.255"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.addr)
			verdict, reason := Evaluate(addr, Options{})
			if verdict != tc.wantVerdict {
				t.Fatalf("Evaluate(%s) = (%v, %q), want %v", tc.addr, verdict, reason, tc.wantVerdict)
			}
			if tc.wantSubstr != "" && !strings.Contains(reason, tc.wantSubstr) {
				t.Fatalf("Evaluate(%s) reason = %q, want substring %q", tc.addr, reason, tc.wantSubstr)
			}
			err := CheckPublic(addr)
			if (err == nil) != (tc.wantVerdict == Allowed) {
				t.Fatalf("CheckPublic(%s) err = %v, want allowed=%v", tc.addr, err, tc.wantVerdict == Allowed)
			}
		})
	}
}

func TestEvaluateRelaxedOptions(t *testing.T) {
	opts := Options{
		AllowDocumentation:  true,
		AllowTransitionIPv6: true,
	}
	allowed := []string{
		"192.0.2.1",
		"198.51.100.1",
		"203.0.113.9",
		"2001:db8::1",
		"3fff::1",
		"64:ff9b::8.8.8.8",
		"2002:0808:0808::1",
		"2001:0:0808:0808:0:0:fefe:fefe",
		// Teredo obfuscated port 0x5efe must not be misclassified as ISATAP.
		"2001:0:0808:0808:0:5efe:fefe:fefe",
	}
	for _, raw := range allowed {
		addr := netip.MustParseAddr(raw)
		if verdict, reason := Evaluate(addr, opts); verdict != Allowed {
			t.Errorf("Evaluate(%s, relaxed) = (%v, %q), want Allowed", raw, verdict, reason)
		}
	}

	// Transition addresses embedding non-public or metadata IPv4 stay rejected.
	rejected := map[string]Verdict{
		"64:ff9b::a00:1":                 NonPublic,
		"64:ff9b::7f00:1":                NonPublic,
		"64:ff9b::168.63.129.16":         Metadata,
		"64:ff9b::192.0.0.192":           Metadata,
		"64:ff9b:1::8.8.8.8":             HardBlocked,
		"2002:0a00:0001::1":              NonPublic,
		"2002:0808:0808::5efe:a9fe:a9fe": Metadata,
		"2001:0:0808:0808:0:0:80ff:fffe": NonPublic,
		"2001:0:a9fe:a9fe:0:0:fefe:fefe": Metadata,
		"2001:0::fefe:fefe":              HardBlocked,
		"2001:2::1":                      NonPublic,
		"::8.8.8.8":                      HardBlocked,
		"::ffff:0:8.8.8.8":               HardBlocked,
		"192.88.99.1":                    NonPublic,
		"0.1.2.3":                        NonPublic,
		"100::1":                         NonPublic,
		"fec0::1":                        NonPublic,
	}
	for raw, want := range rejected {
		addr := netip.MustParseAddr(raw)
		if verdict, reason := Evaluate(addr, opts); verdict != want {
			t.Errorf("Evaluate(%s, relaxed) = (%v, %q), want %v", raw, verdict, reason, want)
		}
	}
}

func TestEvaluateAllowListIsolationAndMetadataOverrides(t *testing.T) {
	opts := Options{
		AllowedCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("127.0.0.1/32"),
			netip.MustParsePrefix("::1/128"),
			netip.MustParsePrefix("168.63.129.16/32"),
			netip.MustParsePrefix("192.0.0.0/24"),
			netip.MustParsePrefix("fd00::/8"),
			netip.MustParsePrefix("fd20:ce::/32"),
			netip.MustParsePrefix("64:ff9b::/96"),
			netip.MustParsePrefix("64:ff9b:1::/48"),
			netip.MustParsePrefix("2002::/16"),
			netip.MustParsePrefix("2001::/32"),
			netip.MustParsePrefix("::/96"),
			netip.MustParsePrefix("::ffff:0:0:0/96"),
		},
		AllowDocumentation:  true,
		AllowTransitionIPv6: true,
	}

	for _, raw := range []string{"10.20.1.4", "127.0.0.1", "::ffff:127.0.0.1", "::1"} {
		if verdict, reason := Evaluate(netip.MustParseAddr(raw), opts); verdict != Allowed {
			t.Fatalf("explicitly allowed %s rejected: (%v, %q)", raw, verdict, reason)
		}
	}

	// Metadata and hard-blocked addresses can never be overridden by AllowedCIDRs.
	for _, raw := range []string{
		"169.254.169.254",
		"169.254.170.2",
		"100.100.100.200",
		"168.63.129.16",
		"192.0.0.192",
		"fd00:ec2::254",
		"fd00:c1::a9fe:a9fe",
		"fd20:ce::254",
		"64:ff9b::a9fe:a9fe",
		"64:ff9b::168.63.129.16",
		"64:ff9b::192.0.0.192",
		"64:ff9b:1::8.8.8.8",
		"2002:a9fe:a9fe::1",
		"::a9fe:a9fe",
		"::7f00:1",
		"::8.8.8.8",
		"::ffff:0:a9fe:a9fe",
		"::ffff:0:8.8.8.8",
		"2001:0:0808:0808:0:0:5601:5601",
		"2001:0:a9fe:a9fe:0:0:fefe:fefe",
		"2606:4700::5efe:168.63.129.16",
	} {
		if verdict, _ := Evaluate(netip.MustParseAddr(raw), opts); verdict == Allowed {
			t.Fatalf("hard-blocked or metadata address %s was allowed by CIDR override", raw)
		}
	}

	// Even overly broad IPv6 prefixes must not allow transition wrappers embedding
	// non-public IPv4 addresses.
	broadV6 := Options{
		AllowedCIDRs: []netip.Prefix{
			netip.MustParsePrefix("::/0"),
			netip.MustParsePrefix("2000::/3"),
			netip.MustParsePrefix("fe80::/10"),
		},
		AllowTransitionIPv6: true,
	}
	for _, raw := range []string{
		"64:ff9b::a00:1",
		"64:ff9b::7f00:1",
		"2002:0a00:0001::1",
		"2001:0:0a00:0001:0:0:fefe:fefe",
		"2606:4700::100:5efe:10.0.0.1",
	} {
		if verdict, _ := Evaluate(netip.MustParseAddr(raw), broadV6); verdict == Allowed {
			t.Fatalf("broad IPv6 allow-list leaked into embedded non-public IPv4 %s", raw)
		}
	}

	// IPv4 allow-list must not leak into IPv6 transition wrappers.
	v4Only := Options{
		AllowedCIDRs:        []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		AllowTransitionIPv6: true,
	}
	for _, raw := range []string{"64:ff9b::a00:1", "2002:0a00:0001::1", "2001:0:0a00:0001:0:0:fefe:fefe"} {
		if verdict, _ := Evaluate(netip.MustParseAddr(raw), v4Only); verdict == Allowed {
			t.Fatalf("IPv4 allow-list leaked into %s", raw)
		}
	}
}

func TestIsMetadataAndInvalidZeroAddr(t *testing.T) {
	if verdict, _ := Evaluate(netip.Addr{}, Options{}); verdict != Invalid {
		t.Fatalf("zero addr verdict = %v, want Invalid", verdict)
	}
	if IsMetadata(netip.Addr{}) {
		t.Fatal("zero addr must not be metadata")
	}
	for _, raw := range []string{
		"169.254.169.254",
		"169.254.170.2",
		"100.100.100.200",
		"168.63.129.16",
		"192.0.0.192",
		"fd00:ec2::254",
		"fd00:c1::a9fe:a9fe",
		"fd20:ce::254",
		"fd20:ce::254%eth0",
		"::ffff:168.63.129.16",
		"::ffff:0:a9fe:a9fe",
		"64:ff9b::192.0.0.192",
		"2002:a9fe:a9fe::1",
		"2606:4700::100:5efe:169.254.169.254",
		"2606:4700::200:5efe:168.63.129.16",
		"2001:0:0808:0808:0:0:5601:5601",
	} {
		if !IsMetadata(netip.MustParseAddr(raw)) {
			t.Errorf("IsMetadata(%s) = false, want true", raw)
		}
	}
	for _, raw := range []string{"1.1.1.1", "10.0.0.1", "::1", "2606:4700:4700::1111"} {
		if IsMetadata(netip.MustParseAddr(raw)) {
			t.Errorf("IsMetadata(%s) = true, want false", raw)
		}
	}
}
