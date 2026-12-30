package atrust

import (
	"encoding/binary"
	"sync"
	"time"

	"github.com/mythologyli/zju-connect/internal/zctcpip"
)

type fragmentKey struct {
	src, dst [16]byte
	id       uint32
	ipv4     bool
	protocol byte
}

type ipDatagram struct {
	header        []byte
	protocol      byte
	data          []byte
	blocks        [1024]byte // one bit for each eight-byte offset in the IP payload
	received, end int
	expires       time.Time
}

type ipFragments struct {
	mu      sync.Mutex
	pending map[fragmentKey]*ipDatagram
}

// packet passes an ordinary IP packet through. For a fragmented IP
// datagram it returns the reassembled packet only on completion. An invalid
// or overlapping fragment discards its datagram without affecting other flows.
func (f *ipFragments) packet(p []byte) []byte {
	if len(p) >= 20 && p[0]>>4 == 4 {
		flags := binary.BigEndian.Uint16(p[6:8])
		if flags&0x3fff == 0 {
			return p
		}
		hlen := int(p[0]&15) * 4
		if hlen < 20 || hlen > len(p) || int(binary.BigEndian.Uint16(p[2:4])) != len(p) {
			return nil
		}
		key := fragmentKey{ipv4: true, protocol: p[9], id: uint32(binary.BigEndian.Uint16(p[4:6]))}
		copy(key.src[:4], p[12:16])
		copy(key.dst[:4], p[16:20])
		return f.add(key, p[:hlen], p[9], p[hlen:], int(flags&0x1fff)*8, flags&0x2000 != 0)
	}
	if len(p) < 40 || p[0]>>4 != 6 || p[6] != 44 {
		return p
	}
	if len(p) < 48 || int(binary.BigEndian.Uint16(p[4:6]))+40 != len(p) {
		return nil
	}
	flags := binary.BigEndian.Uint16(p[42:44])
	// RFC 8200 §4.5 ignores both reserved bits on reception.
	offset := int(flags & 0xfff8)
	more := flags&1 != 0
	payload := p[48:]
	if offset == 0 {
		// Only the fragment at offset zero specifies the upper-layer protocol.
		if p[40] != zctcpip.TCP && p[40] != zctcpip.UDP && p[40] != zctcpip.ICMPv6 {
			return nil
		}
		if !more {
			// RFC 6946: even if an ordinary datagram has the same identification,
			// an atomic fragment must neither occupy nor invalidate that queue.
			if len(payload) == 0 {
				return nil
			}
			return ipv6WithoutFragment(p[:40], p[40], payload)
		}
	}

	key := fragmentKey{src: [16]byte(p[8:24]), dst: [16]byte(p[24:40]), id: binary.BigEndian.Uint32(p[44:48])}
	return f.add(key, p[:40], p[40], payload, offset, more)
}

func (f *ipFragments) add(key fragmentKey, header []byte, protocol byte, payload []byte, offset int, more bool) []byte {
	end := offset + len(payload)
	f.mu.Lock()
	defer f.mu.Unlock()
	if end > 65535 || len(payload) == 0 || (more && len(payload)%8 != 0) {
		delete(f.pending, key)
		return nil
	}
	now := time.Now()
	for key, datagram := range f.pending {
		if !now.Before(datagram.expires) {
			delete(f.pending, key)
		}
	}
	d := f.pending[key]
	if d == nil {
		const maxPendingDatagrams = 64
		if len(f.pending) >= maxPendingDatagrams {
			return nil
		}
		if f.pending == nil {
			f.pending = make(map[fragmentKey]*ipDatagram)
		}
		d = &ipDatagram{end: -1, expires: now.Add(time.Minute)}
		f.pending[key] = d
	}
	if (d.end >= 0 && (end > d.end || !more || (more && end == d.end))) || (!more && len(d.data) > end) {
		delete(f.pending, key)
		return nil
	}
	for block := offset / 8; block <= (end-1)/8; block++ {
		bit := byte(1) << uint(block%8)
		if d.blocks[block/8]&bit != 0 {
			delete(f.pending, key)
			return nil
		}
		d.blocks[block/8] |= bit
	}
	if !more {
		d.end = end
	}
	if offset == 0 {
		d.header = append([]byte(nil), header...)
		d.protocol = protocol
	}
	if end > len(d.data) {
		d.data = append(d.data, make([]byte, end-len(d.data))...)
	}
	copy(d.data[offset:end], payload)
	d.received += len(payload)
	if d.end < 0 || d.received != d.end {
		return nil
	}
	delete(f.pending, key)
	if key.ipv4 {
		if len(d.header)+d.end > 65535 {
			return nil
		}
		out := zctcpip.IPv4Packet(append(d.header, d.data...))
		out.SetTotalLength(uint16(len(out)))
		binary.BigEndian.PutUint16(out[6:8], 0)
		out.ResetChecksum()
		return out
	}
	return ipv6WithoutFragment(d.header, d.protocol, d.data[:d.end])
}

func ipv6WithoutFragment(header []byte, protocol byte, payload []byte) []byte {
	out := make([]byte, 40+len(payload))
	copy(out, header)
	copy(out[40:], payload)
	out[6] = protocol
	binary.BigEndian.PutUint16(out[4:6], uint16(len(payload)))
	return out
}
