package trap

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

type httpServer struct {
	addr string
	store

	ln  net.Listener
	srv *http.Server
}

// NewHTTPServer returns an HTTP collector that records every request against
// the current case and replies 200 OK with body "ok" (spec §8.2).
func NewHTTPServer(addr string) Server {
	return &httpServer{addr: addr, store: newStore()}
}

func (h *httpServer) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", h.addr)
	if err != nil {
		return fmt.Errorf("trap http listen %s: %w", h.addr, err)
	}
	h.ln = ln
	h.addr = ln.Addr().String() // resolve ephemeral ports
	h.srv = &http.Server{Handler: http.HandlerFunc(h.handle)}
	go h.srv.Serve(ln)
	return nil
}

func (h *httpServer) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
	h.append(Payload{
		Timestamp:   time.Now().UTC(),
		Protocol:    ProtoHTTP,
		RemoteAddr:  r.RemoteAddr,
		Method:      r.Method,
		Path:        r.URL.Path,
		ContentType: r.Header.Get("Content-Type"),
		Body:        body,
	})
	w.WriteHeader(http.StatusOK)
	io.WriteString(w, "ok")
}

func (h *httpServer) Stop(ctx context.Context) error {
	if h.srv == nil {
		return nil
	}
	return h.srv.Shutdown(ctx)
}

func (h *httpServer) BeginCase(caseID string)      { h.beginCase(caseID) }
func (h *httpServer) CurrentPayloads() []Payload   { return h.currentPayloads() }
func (h *httpServer) Payloads(id string) []Payload { return h.payloads(id) }
func (h *httpServer) Addr() string                 { return h.addr }
func (h *httpServer) Protocol() Protocol           { return ProtoHTTP }
