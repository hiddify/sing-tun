package tun

import "net/netip"

// hCongestionFor is the congestion control of a new connection with peer. One server may have clients in
// tunnels that lose packets, where BBR is right, and in others that do not, where Cubic was faster.
func (s *Go) hCongestionFor(peer netip.Addr) *goCongestionOps {
	if s.hCongestion != nil {
		if ops, found := goCongestionRegistry[s.hCongestion(peer)]; found {
			return ops
		}
	}
	return s.congestion
}
