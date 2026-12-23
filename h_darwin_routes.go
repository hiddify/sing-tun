package tun

import (
	"net/netip"
	"slices"
)

// hWithOwnPrefixes adds the TUN's own address prefixes (172.19.0.0/28, fdfe:dcba:9876::/126) to
// the routes on macOS, outside a Network Extension. The interface there is point-to-point
// (tun_darwin.go sets Dstaddr to the address), so only the TUN's own address gets a route of its
// own; the rest of its prefix, with the next address, which was the system resolver before
// DarwinDNSAddress and is still answered, follows the auto_route ranges (1.0.0.0/8 to 128.0.0.0/1). Another VPN's more specific route,
// such as a split tunnel's 172.16.0.0/12, then won and every DNS query went to it and timed out
// (hiddify-app #2988). The route_address and plain branches of BuildAutoRouteRanges add these
// prefixes already; they are added here after route_exclude_address, so an excluded private range
// cannot take them out either.
func hWithOwnPrefixes(routeRanges []netip.Prefix, o *Options, darwinRoutes bool) []netip.Prefix {
	if !darwinRoutes {
		return routeRanges
	}
	for _, address := range slices.Concat(o.Inet4Address, o.Inet6Address) {
		if address.Bits() >= address.Addr().BitLen() {
			continue
		}
		prefix := address.Masked()
		if !slices.Contains(routeRanges, prefix) {
			routeRanges = append(routeRanges, prefix)
		}
	}
	return routeRanges
}
