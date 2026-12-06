package server

import (
	"io"
	"net"
	"testing"
	"time"
)

var fuzzMQTTSrv *Server

func fuzzMQTTServer(t testing.TB) *Server {
	if fuzzMQTTSrv != nil {
		return fuzzMQTTSrv
	}
	o := testMQTTDefaultOptions()
	o.NoLog = true
	o.StoreDir = t.TempDir()
	s, err := NewServer(o)
	if err != nil {
		t.Fatal(err)
	}
	go s.Start()
	if !s.ReadyForConnections(10 * time.Second) {
		t.Fatal("not ready")
	}
	fuzzMQTTSrv = s
	return s
}

// FuzzMQTTStream feeds an arbitrary byte stream to a live MQTT listener.
// A panic in any server goroutine kills the process, which go fuzz reports.
func FuzzMQTTStream(f *testing.F) {
	connect := []byte{0x10, 0x0c, 0, 4, 'M', 'Q', 'T', 'T', 4, 2, 0, 30, 0, 0}
	f.Add(connect)
	f.Add(append(append([]byte{}, connect...), 0x82, 0x08, 0, 1, 0, 3, 'a', '/', 'b', 1))                      // SUBSCRIBE qos1
	f.Add(append(append([]byte{}, connect...), 0x32, 0x08, 0, 3, 'a', '/', 'b', 0, 5, 'x'))                      // PUBLISH qos1
	f.Add(append(append([]byte{}, connect...), 0x30, 0x07, 0, 3, 'a', '/', 'b', 'h', 'i'))                       // PUBLISH qos0
	f.Add(append(append([]byte{}, connect...), 0x62, 0x02, 0, 1, 0x82, 0x08, 0, 2, 0, 3, 'a', '/', 'b', 2))      // PUBREL, SUB qos2
	f.Add(append(append([]byte{}, connect...), 0xa2, 0x05, 0, 3, 0, 1, 'a'))                                      // UNSUBSCRIBE
	f.Add(append(append([]byte{}, connect...), 0xc0, 0, 0xe0, 0))                                                  // PINGREQ DISCONNECT
	f.Fuzz(func(t *testing.T, data []byte) {
		s := fuzzMQTTServer(t)
		conn, err := net.DialTimeout("tcp", s.getOpts().MQTT.Host+":"+itoa(s.getOpts().MQTT.Port), time.Second)
		if err != nil {
			t.Skip()
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(300 * time.Millisecond))
		conn.Write(data)
		if tc, ok := conn.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		io.Copy(io.Discard, conn)
	})
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [12]byte
	n := len(b)
	for i > 0 {
		n--
		b[n] = byte('0' + i%10)
		i /= 10
	}
	return string(b[n:])
}
