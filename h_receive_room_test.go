package tun

import "testing"

type hTestRoom struct {
	most   uint64
	closed int
}

func (r *hTestRoom) Grow(_, from, to uint64) uint64 { return max(from, min(to, r.most)) }
func (r *hTestRoom) Close()                         { r.closed++ }

func TestH_ReceiveRoom(t *testing.T) {
	var rooms []*hTestRoom
	HNewReceiveRoom = func() HReceiveRoom {
		rooms = append(rooms, &hTestRoom{most: 256 << 10})
		return rooms[len(rooms)-1]
	}
	defer func() { HNewReceiveRoom = nil }()

	tunnel := &Go{}
	tunnel.hOverTunnel()
	if !tunnel.hTunnel || tunnel.profile.receiveMax != hReceiveMax || rooms[0].closed != 1 {
		t.Fatal("a tunnel's stack is not limited, or keeps the room it asked with")
	}
	conn := &GoConn{engine: &goEngine{stack: tunnel}, receiveCapacity: 64 << 10}
	for _, c := range []struct{ now, asked, want uint64 }{
		{64 << 10, 128 << 10, 128 << 10},
		{128 << 10, 1 << 20, 256 << 10},
		{512 << 10, 1 << 20, 512 << 10}, // never less than it is
	} {
		conn.receiveCapacity = c.now
		if got := conn.hCapacity(c.asked); got != c.want {
			t.Fatalf("%d of %d asked, want %d", got, c.asked, c.want)
		}
	}
	if len(rooms) != 2 {
		t.Fatalf("%d rooms for one connection", len(rooms)-1)
	}
	conn.hCloseRoom()
	conn.dead = true
	if conn.hCapacity(1<<20) != 1<<20 || len(rooms) != 2 || rooms[1].closed != 1 {
		t.Fatal("an ended connection takes room")
	}

	// the TUN's own stack, and one with memory enough
	conn = &GoConn{engine: &goEngine{stack: &Go{}}}
	if conn.hCapacity(8<<20) != 8<<20 || len(rooms) != 2 {
		t.Fatal("a local connection is limited")
	}
	HNewReceiveRoom = func() HReceiveRoom { return nil }
	large := &Go{}
	if large.hOverTunnel(); large.hTunnel {
		t.Fatal("limited with memory enough")
	}
}
