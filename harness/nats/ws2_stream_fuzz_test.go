package server

import (
	"bytes"
	"compress/flate"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

// FuzzWSStreamV2: structured. data[0] = mode (bit0 permessage-deflate, bit1 mqtt subproto,
// bit2 send frames unmasked sometimes). Remaining bytes are a script: each step is
// [ctl][len][payload...] where ctl low nibble = opcode, bit4 FIN, bit5 RSV1 (compress payload with
// deflate, tail stripped), bit6 raw-deflate (payload given as-is, RSV1 set), bit7 no-mask.
// Payload is wrapped in a valid masked frame so the server's parser reaches the protocol layer.
func FuzzWSStreamV2(f *testing.F) {
	nats := []byte("CONNECT {\"verbose\":false}\r\nPING\r\nSUB a 1\r\nPUB a 2\r\nhi\r\n")
	mqtt := []byte{0x10, 0x0c, 0, 4, 'M', 'Q', 'T', 'T', 4, 2, 0, 30, 0, 0}
	step := func(ctl byte, p []byte) []byte { return append([]byte{ctl, byte(len(p))}, p...) }
	f.Add(append([]byte{0}, step(0x12, nats)...))
	f.Add(append([]byte{1}, step(0x32, nats)...))
	f.Add(append([]byte{3}, step(0x32, mqtt)...))
	f.Add(append([]byte{2}, step(0x12, mqtt)...))
	f.Add(append([]byte{1}, append(step(0x02, nats[:10]), step(0x20, nats[10:])...)...)) // fragmented, rsv1 on cont
	f.Add(append([]byte{0}, append(step(0x02, nats[:10]), step(0x10, nats[10:])...)...)) // continuation op 0
	f.Add(append([]byte{0}, step(0x19, []byte("p"))...))
	f.Add(append([]byte{0}, step(0x18, []byte{3, 232})...))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 2 {
			return
		}
		s := fuzzWSServer(t)
		mode := data[0]
		port := s.getOpts().Websocket.Port
		hdr := "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
		if mode&1 != 0 {
			hdr += "Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover; server_no_context_takeover\r\n"
		}
		if mode&2 != 0 {
			hdr += "Sec-WebSocket-Protocol: mqtt\r\n"
		}
		hdr += "\r\n"
		var out bytes.Buffer
		out.WriteString(hdr)
		rest := data[1:]
		for len(rest) >= 2 && out.Len() < 1<<18 {
			ctl, n := rest[0], int(rest[1])
			rest = rest[2:]
			if n > len(rest) {
				n = len(rest)
			}
			p := rest[:n]
			rest = rest[n:]
			op := ctl & 0x0f
			b0 := op
			if ctl&0x10 != 0 {
				b0 |= 0x80
			}
			if ctl&0x20 != 0 {
				b0 |= 0x40
				var cb bytes.Buffer
				w, _ := flate.NewWriter(&cb, flate.BestSpeed)
				w.Write(p)
				w.Flush()
				c := cb.Bytes()
				if len(c) >= 4 {
					c = c[:len(c)-4]
				}
				p = c
			} else if ctl&0x40 != 0 {
				b0 |= 0x40
			}
			mask := ctl&0x80 == 0
			var l []byte
			mb := byte(0)
			if mask {
				mb = 0x80
			}
			switch {
			case len(p) < 126:
				l = []byte{mb | byte(len(p))}
			case len(p) < 65536:
				l = []byte{mb | 126, byte(len(p) >> 8), byte(len(p))}
			default:
				l = []byte{mb | 127, 0, 0, 0, 0, byte(len(p) >> 24), byte(len(p) >> 16), byte(len(p) >> 8), byte(len(p))}
			}
			out.WriteByte(b0)
			out.Write(l)
			if mask {
				key := []byte{1, 2, 3, 4}
				out.Write(key)
				m := make([]byte, len(p))
				for i := range p {
					m[i] = p[i] ^ key[i&3]
				}
				out.Write(m)
			} else {
				out.Write(p)
			}
		}
		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second)
		if err != nil {
			t.Skip()
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(300 * time.Millisecond))
		conn.Write(out.Bytes())
		if tc, ok := conn.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		io.Copy(io.Discard, conn)
	})
}
