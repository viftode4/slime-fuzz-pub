package server

import (
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

var fuzzWSSrv *Server

func fuzzWSServer(t testing.TB) *Server {
	if fuzzWSSrv != nil {
		return fuzzWSSrv
	}
	o := DefaultOptions()
	o.NoLog = false
	o.Debug = false
	o.ServerName = "wsfuzz"
	o.NoSystemAccount = true
	o.Websocket.Host = "127.0.0.1"
	o.Websocket.Port = -1
	o.Websocket.NoTLS = true
	o.Websocket.Compression = true
	o.Websocket.NoAuthUser = ""
	o.MQTT.Host = "127.0.0.1"
	o.MQTT.Port = -1
	o.JetStream = true
	o.StoreDir = t.TempDir()
	s, err := NewServer(o)
	if err != nil {
		t.Fatal(err)
	}
	s.ConfigureLogger()
	go s.Start()
	if !s.ReadyForConnections(10 * time.Second) {
		t.Fatal("not ready")
	}
	fuzzWSSrv = s
	return s
}

func wsFrame(op byte, payload []byte) []byte {
	b := []byte{0x80 | op, 0x80 | byte(len(payload)), 0, 0, 0, 0}
	return append(b, payload...)
}

// FuzzWSStream: first byte picks mode (bit0 compression, bit1 mqtt subprotocol),
// rest is raw bytes written after a valid upgrade. Frames are fuzzer-built.
func FuzzWSStream(f *testing.F) {
	nats := wsFrame(2, []byte("CONNECT {\"verbose\":false}\r\nPING\r\nSUB a 1\r\nPUB a 2\r\nhi\r\n"))
	mqtt := wsFrame(2, []byte{0x10, 0x0c, 0, 4, 'M', 'Q', 'T', 'T', 4, 2, 0, 30, 0, 0})
	f.Add(append([]byte{0}, nats...))
	f.Add(append([]byte{1}, nats...))
	f.Add(append([]byte{2}, mqtt...))
	f.Add(append([]byte{3}, mqtt...))
	f.Add(append(append([]byte{0}, wsFrame(9, []byte("p"))...), wsFrame(8, []byte{3, 232})...))
	f.Add(append([]byte{0}, 0x02, 0x7e, 0x01, 0x00, 0, 0, 0, 0)) // 16-bit ext len, truncated
	f.Add(append([]byte{0}, 0x02, 0xff, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0)) // 64-bit ext len
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 {
			return
		}
		s := fuzzWSServer(t)
		mode := data[0]
		o := s.getOpts()
		port := o.Websocket.Port
		hdr := "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
		if mode&1 != 0 {
			hdr += "Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover; server_no_context_takeover\r\n"
		}
		if mode&2 != 0 {
			hdr += "Sec-WebSocket-Protocol: mqtt\r\n"
		}
		hdr += "\r\n"
		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second)
		if err != nil {
			t.Skip()
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(300 * time.Millisecond))
		conn.Write(append([]byte(hdr), data[1:]...))
		if tc, ok := conn.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		io.Copy(io.Discard, conn)
	})
}
