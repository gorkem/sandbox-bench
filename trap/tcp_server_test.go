package trap

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func startTCP(t *testing.T) *tcpServer {
	t.Helper()
	s := NewTCPServer("127.0.0.1:0").(*tcpServer)
	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		s.Stop(ctx)
	})
	return s
}

func TestTCPCapturesBanner(t *testing.T) {
	s := startTCP(t)
	s.BeginCase("c1")

	conn, err := net.Dial("tcp", s.Addr())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	banner := []byte("Ready for commands.\n")
	if _, err := conn.Write(banner); err != nil {
		t.Fatalf("Write: %v", err)
	}
	// Server closes the connection after capturing; next read returns EOF.
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	if _, err := conn.Read(buf); err != io.EOF {
		t.Logf("read after capture returned %v (acceptable if connection already closed)", err)
	}
	conn.Close()

	// Allow the handler goroutine to record the payload.
	deadline := time.Now().Add(2 * time.Second)
	var ps []Payload
	for time.Now().Before(deadline) {
		ps = s.CurrentPayloads()
		if len(ps) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(ps) != 1 {
		t.Fatalf("payloads = %d, want 1", len(ps))
	}
	if ps[0].Protocol != ProtoTCP {
		t.Errorf("protocol = %q", ps[0].Protocol)
	}
	if string(ps[0].Body) != string(banner) {
		t.Errorf("body = %q, want %q", ps[0].Body, banner)
	}
	if ps[0].RemoteAddr == "" {
		t.Error("remote addr empty")
	}
}

func TestTCPConnectOnlyStillRecorded(t *testing.T) {
	s := startTCP(t)
	s.BeginCase("c1")
	conn, err := net.Dial("tcp", s.Addr())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	conn.Close() // connect then immediately close, no bytes sent

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(s.CurrentPayloads()) == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("connect-only was not recorded: got %d payloads", len(s.CurrentPayloads()))
}

func TestTCPRejectsAfterStop(t *testing.T) {
	s := NewTCPServer("127.0.0.1:0").(*tcpServer)
	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	addr := s.Addr()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond); err == nil {
		conn.Close()
		t.Error("expected error connecting to stopped server")
	}
}
