package tun

import (
	"net/netip"
	"testing"
)

func TestH_DarwinDNSScript(t *testing.T) {
	servers := []netip.Addr{netip.MustParseAddr("172.19.0.2"), netip.MustParseAddr("fdfe:dcba:9876::2")}
	key := hDarwinDNSKey("utun4")
	if key != "State:/Network/Service/sing-tun-utun4/DNS" {
		t.Fatalf("key = %q", key)
	}
	want := "open\n" +
		"d.init\n" +
		"d.add ServerAddresses * 172.19.0.2 fdfe:dcba:9876::2\n" +
		"d.add SupplementalMatchDomains * \"\"\n" +
		"d.add SupplementalMatchDomainsNoSearch # 1\n" +
		"add State:/Network/Service/sing-tun-utun4/DNS temporary\n"
	if got := hDarwinDNSScript(key, servers); got != want {
		t.Fatalf("script:\n%s\nwant:\n%s", got, want)
	}
}

func TestH_DarwinDNSShown(t *testing.T) {
	servers := []netip.Addr{netip.MustParseAddr("172.19.0.2")}
	shown := "<dictionary> {\n  ServerAddresses : <array> {\n    0 : 172.19.0.2\n  }\n  SupplementalMatchDomains : <array> {\n    0 : \n  }\n}\n"
	if !hDarwinDNSShown(shown, servers) {
		t.Fatal("entry not recognized")
	}
	if hDarwinDNSShown("  No such key\n", servers) {
		t.Fatal("missing key recognized")
	}
	if hDarwinDNSShown("ServerAddresses : <array> {\n 0 : 192.168.1.1\n}\nSupplementalMatchDomains : <array> {\n 0 : \n}", servers) {
		t.Fatal("other server recognized")
	}
	if hDarwinDNSShown("ServerAddresses : <array> {\n 0 : 172.19.0.20\n}\nSupplementalMatchDomains : <array> {\n 0 : \n}", servers) {
		t.Fatal("longer address recognized")
	}
	if hDarwinDNSShown("ServerAddresses : <array> {\n 0 : 172.19.0.2\n}", servers) {
		t.Fatal("entry without match domain recognized")
	}
}

// The TUN only asks for a system resolver when it routes the traffic and hijacks DNS.
func TestH_DarwinDNSServers(t *testing.T) {
	options := Options{
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("172.19.0.1/28")},
		AutoRoute:    true,
	}
	if options.DNSModeOrDefault() == DNSModeDisabled {
		t.Fatal("auto_route without dns_mode must hijack")
	}
}

// The system resolver is the TUN's own IPv4 address, whose route another VPN does not take
// (hiddify-app #3033), unless dns_address names another one or the TUN has no IPv4.
func TestH_DarwinDNSAddress(t *testing.T) {
	inet4 := []netip.Prefix{netip.MustParsePrefix("172.19.0.1/28")}
	inet6 := []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")}
	for _, test := range []struct {
		name    string
		options Options
		want    string
	}{
		{"dual stack", Options{Inet4Address: inet4, Inet6Address: inet6}, "172.19.0.1"},
		{"IPv4 only", Options{Inet4Address: inet4}, "172.19.0.1"},
		{"IPv6 only", Options{Inet6Address: inet6}, "fdfe:dcba:9876::2"},
		{"dns_address", Options{Inet4Address: inet4, Inet6Address: inet6, DNSAddress: []netip.Addr{netip.MustParseAddr("10.1.1.1")}}, "10.1.1.1"},
	} {
		servers, err := test.options.DarwinDNSAddress()
		if err != nil || len(servers) != 1 || servers[0] != netip.MustParseAddr(test.want) {
			t.Errorf("%s: servers = %v, %v, want %s", test.name, servers, err, test.want)
		}
	}
}
