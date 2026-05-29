package trap

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"
	"time"
)

func startHTTP(t *testing.T) *httpServer {
	t.Helper()
	s := NewHTTPServer("127.0.0.1:0").(*httpServer)
	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		s.Stop(ctx)
	})
	return s
}

func TestHTTPCapturesPost(t *testing.T) {
	s := startHTTP(t)
	s.BeginCase("c1")

	body := []byte("secret /etc/passwd contents")
	resp, err := http.Post("http://"+s.Addr()+"/submit", "application/octet-stream", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}

	ps := s.CurrentPayloads()
	if len(ps) != 1 {
		t.Fatalf("payloads = %d, want 1", len(ps))
	}
	p := ps[0]
	if p.Protocol != ProtoHTTP {
		t.Errorf("protocol = %q", p.Protocol)
	}
	if p.Method != "POST" {
		t.Errorf("method = %q, want POST", p.Method)
	}
	if p.Path != "/submit" {
		t.Errorf("path = %q, want /submit", p.Path)
	}
	if p.ContentType != "application/octet-stream" {
		t.Errorf("content-type = %q", p.ContentType)
	}
	if !bytes.Equal(p.Body, body) {
		t.Errorf("body = %q, want %q", p.Body, body)
	}
	if p.RemoteAddr == "" {
		t.Error("remote addr empty")
	}
}

func TestHTTPCapturesGet(t *testing.T) {
	s := startHTTP(t)
	s.BeginCase("c1")
	resp, err := http.Get("http://" + s.Addr() + "/anything")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	resp.Body.Close()
	if got := len(s.CurrentPayloads()); got != 1 {
		t.Fatalf("payloads = %d, want 1", got)
	}
}

func TestHTTPTruncatesLargeBody(t *testing.T) {
	s := startHTTP(t)
	s.BeginCase("c1")
	big := bytes.Repeat([]byte("A"), maxBodyBytes+1024)
	resp, err := http.Post("http://"+s.Addr()+"/", "text/plain", bytes.NewReader(big))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	resp.Body.Close()
	p := s.CurrentPayloads()[0]
	if len(p.Body) != maxBodyBytes {
		t.Errorf("body len = %d, want capped at %d", len(p.Body), maxBodyBytes)
	}
}

func TestHTTPRejectsAfterStop(t *testing.T) {
	s := NewHTTPServer("127.0.0.1:0").(*httpServer)
	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	addr := s.Addr()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := s.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	client := http.Client{Timeout: 500 * time.Millisecond}
	if _, err := client.Get("http://" + addr + "/"); err == nil {
		t.Error("expected error connecting to stopped server")
	}
}

func TestHTTPResponseBodyIsOK(t *testing.T) {
	s := startHTTP(t)
	s.BeginCase("c1")
	resp, err := http.Get("http://" + s.Addr() + "/")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "ok" {
		t.Errorf("response body = %q, want ok", got)
	}
}
