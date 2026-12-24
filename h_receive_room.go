package tun

// HReceiveRoom is how much one connection of a tunnel (WireGuard, OpenVPN, …) may hold for its app.
type HReceiveRoom interface {
	// Grow asks for a receive window of to bytes instead of from, after the app read so many in all, and
	// returns what it may be, at least from. It is asked about once in a round trip while the app reads.
	Grow(read, from, to uint64) uint64
	// Close gives everything back, with the connection.
	Close()
}

// HNewReceiveRoom makes the room of a new connection. Without it, or when it returns nil, a window grows up
// to the profile's largest one, whatever memory there is. Set it before any stack is made.
var HNewReceiveRoom func() HReceiveRoom

// hReceiveMax is how far a window may grow where HNewReceiveRoom decides: also with the compact profile, of
// which the 256 KB carry only 20 Mbit/s at 100 ms.
const hReceiveMax = 4 << 20

// hOverTunnel is for a stack whose connections go to a tunnel's server. Those of the TUN itself are local: what
// is in a window of theirs is on its way again at once.
func (s *Go) hOverTunnel() {
	if HNewReceiveRoom == nil {
		return
	}
	if room := HNewReceiveRoom(); room != nil {
		room.Close()
		s.hTunnel = true
		s.profile.receiveMax = hReceiveMax
	}
}

// hCapacity is what the receive window may be instead of capacity.
func (c *GoConn) hCapacity(capacity uint64) uint64 {
	if !c.engine.stack.hTunnel || c.dead {
		return capacity
	}
	if c.hRoom == nil {
		if c.hRoom = HNewReceiveRoom(); c.hRoom == nil {
			return capacity
		}
	}
	return max(c.receiveCapacity, min(capacity, c.hRoom.Grow(c.consumedTail.Load(), c.receiveCapacity, capacity)))
}

// hCloseRoom may be called more than once.
func (c *GoConn) hCloseRoom() {
	if c.hRoom != nil {
		c.hRoom.Close()
	}
}
