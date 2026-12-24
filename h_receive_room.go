package tun

// HReceiveRoom is how much one connection of a tunnel (WireGuard, OpenVPN, …) may hold for its app.
type HReceiveRoom interface {
	// Arrived tells of n bytes more that came.
	Arrived(n uint64)
	// Grow asks for a receive window of to bytes instead of from, after the app read so many in all, and
	// returns what it may be, at least from. It is asked about once in a round trip while the app reads.
	Grow(read, from, to uint64) uint64
	// Close gives everything back, with the connection.
	Close()
}

// HNewReceiveRoom makes the room of a new connection, of which waits says how much came that the app did not
// read yet; it may be called at any time until Close. Without it, or when it returns nil, a window grows up
// to the profile's largest one, whatever memory there is. Set it before any stack is made.
var HNewReceiveRoom func(waits func() uint64) HReceiveRoom

// hReceiveMax is how far a window may grow where HNewReceiveRoom decides: also with the compact profile, of
// which the 256 KB carry only 20 Mbit/s at 100 ms.
const hReceiveMax = 4 << 20

// hOverTunnel is for a stack whose connections go to a tunnel's server. Those of the TUN itself are local: what
// is in a window of theirs is on its way again at once.
func (s *Go) hOverTunnel() {
	if HNewReceiveRoom == nil {
		return
	}
	if room := HNewReceiveRoom(func() uint64 { return 0 }); room != nil {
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
		if c.hRoom = HNewReceiveRoom(c.hWaits); c.hRoom == nil {
			return capacity
		}
		c.hTold = c.receiveNext
	}
	return max(c.receiveCapacity, min(capacity, c.hRoom.Grow(c.consumedTail.Load(), c.receiveCapacity, capacity)))
}

// hToldStep is how much comes until the room is told.
const hToldStep = 64 << 10

// hArrived tells the room what came. A paused app's connection, and one with the largest window already, ask
// for no more of it, and would look as if they carried nothing. It runs before every ACK.
func (c *GoConn) hArrived() {
	if c.hRoom != nil && c.receiveNext-c.hTold >= hToldStep {
		c.hRoom.Arrived(c.receiveNext - c.hTold)
		c.hTold = c.receiveNext
	}
}

// hWaits is how much the app has not read. Any goroutine may call it.
func (c *GoConn) hWaits() uint64 {
	consumed := c.consumedTail.Load() // first: it is never above what was available then
	return max(c.receiveAvailable.Load(), consumed) - consumed
}

// hCloseRoom may be called more than once.
func (c *GoConn) hCloseRoom() {
	if c.hRoom != nil {
		c.hRoom.Close()
	}
}
