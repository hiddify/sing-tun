package tun

import (
	"net/netip"
	"runtime"
	"slices"
	"testing"
)

func hTestOptions(exclude ...string) *Options {
	o := &Options{
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("172.19.0.1/28")},
		Inet6Address: []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
		AutoRoute:    true,
	}
	for _, e := range exclude {
		p := netip.MustParsePrefix(e)
		if p.Addr().Is4() {
			o.Inet4RouteExcludeAddress = append(o.Inet4RouteExcludeAddress, p)
		} else {
			o.Inet6RouteExcludeAddress = append(o.Inet6RouteExcludeAddress, p)
		}
	}
	return o
}

// longestMatch is the TUN route a lookup of addr picks, by prefix length as the kernel does.
func longestMatch(routes []netip.Prefix, addr netip.Addr) (netip.Prefix, bool) {
	var best netip.Prefix
	found := false
	for _, r := range routes {
		if r.Contains(addr) && (!found || r.Bits() > best.Bits()) {
			best, found = r, true
		}
	}
	return best, found
}

// The system resolver hSetSystemDNS registers (the TUN's next address) must have a TUN route
// more specific than another VPN's split-tunnel route such as 172.16.0.0/12 (hiddify-app #2988).
func TestH_DarwinRoutesCoverTunDNS(t *testing.T) {
	for _, exclude := range [][]string{nil, {"172.16.0.0/12", "fc00::/7"}} {
		o := hTestOptions(exclude...)
		ranges, err := o.BuildAutoRouteRanges(false)
		if err != nil {
			t.Fatal(err)
		}
		ranges = hWithOwnPrefixes(ranges, o, true)
		servers, err := o.DNSServerAddress()
		if err != nil {
			t.Fatal(err)
		}
		for _, server := range servers {
			route, ok := longestMatch(ranges, server)
			other := netip.MustParsePrefix("172.16.0.0/12")
			if server.Is6() {
				other = netip.MustParsePrefix("fc00::/7")
			}
			if !ok || route.Bits() <= other.Bits() {
				t.Errorf("exclude %v: dns %s routed by %v (found %v), loses to %s", exclude, server, route, ok, other)
			}
		}
		if n := len(ranges); n != len(slicesCompact(ranges)) {
			t.Errorf("duplicate routes: %v", ranges)
		}
	}
}

func TestH_OwnPrefixesOnlyOnDarwinRoutes(t *testing.T) {
	o := hTestOptions()
	ranges, _ := o.BuildAutoRouteRanges(true)
	if got := hWithOwnPrefixes(slices.Clone(ranges), o, false); !slices.Equal(got, ranges) {
		t.Errorf("changed routes without darwinRoutes: %v", got)
	}
	o.Inet4Address = []netip.Prefix{netip.MustParsePrefix("172.19.0.1/32")}
	o.Inet6Address = nil
	if got := hWithOwnPrefixes(nil, o, true); len(got) != 0 {
		t.Errorf("a /32 address needs no prefix route: %v", got)
	}
}

// On macOS itself the routes BuildAutoRouteRanges returns carry the prefix.
func TestH_DarwinBuildAutoRouteRanges(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin only")
	}
	ranges, err := hTestOptions("172.16.0.0/12").BuildAutoRouteRanges(false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(ranges, netip.MustParsePrefix("172.19.0.0/28")) {
		t.Errorf("no TUN prefix in %v", ranges)
	}
}

func slicesCompact(p []netip.Prefix) []netip.Prefix {
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	for _, x := range p {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}
