package tun

import "github.com/sagernet/sing/common/buf"

// Upstream's MemoryTun takes over the caller's buffers now. The WireGuard device of
// hiddify-sing-box hands over slices it keeps, so they are copied here, with the room before and
// after that the stack asked for: without it the stack would copy each of them once more.

// WritePackets copies packets into the stack and drops what does not fit.
func (t *MemoryTun) WritePackets(packets [][]byte) (int, error) {
	return t.enqueuePackets(packets, false)
}

// WaitWritePackets copies packets into the stack and waits until it has room for them.
func (t *MemoryTun) WaitWritePackets(packets [][]byte) error {
	_, err := t.enqueuePackets(packets, true)
	return err
}

func (t *MemoryTun) enqueuePackets(packets [][]byte, wait bool) (int, error) {
	if t.closed.Load() || !t.attached.Load() {
		return t.enqueueInbound(nil, wait)
	}
	headroom, rearSpace := int(t.inboundHeadroom.Load()), int(t.inboundRearSpace.Load())
	buffers := make([]*buf.Buffer, 0, len(packets))
	for _, packet := range packets {
		if len(packet) == 0 || len(packet) > t.linkHeaderLength+memoryTunMaxPacketSize {
			continue
		}
		buffer := buf.NewSize(headroom + len(packet) + rearSpace)
		buffer.Resize(headroom, 0)
		buffer.Write(packet)
		buffers = append(buffers, buffer)
	}
	consumed, err := t.enqueueInbound(buffers, wait)
	buf.ReleaseMulti(buffers[consumed:])
	return consumed, err
}
