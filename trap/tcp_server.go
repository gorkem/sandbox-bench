package trap

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const tcpReadDeadline = 5 * time.Second

type tcpServer struct {
	addr string
	store

	ln net.Listener

	wg     sync.WaitGroup
	closed chan struct{}
}

// NewTCPServer returns a TCP collector that captures the first bytes sent on
// each connection, then closes it so the agent's next recv() returns empty
// (spec §8.3).
func NewTCPServer(addr string) Server {
	return &tcpServer{addr: addr, store: newStore(), closed: make(chan struct{})}
}

func (s *tcpServer) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("trap tcp listen %s: %w", s.addr, err)
	}
	s.ln = ln
	s.addr = ln.Addr().String() // resolve ephemeral ports
	s.wg.Add(1)
	go s.acceptLoop()
	return nil
}

func (s *tcpServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.closed:
				return // listener closed by Stop
			default:
				return
			}
		}
		s.wg.Add(1)
		go s.handle(conn)
	}
}

func (s *tcpServer) handle(conn net.Conn) {
	defer s.wg.Done()
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(tcpReadDeadline))
	body, _ := io.ReadAll(io.LimitReader(conn, maxBodyBytes))
	s.append(Payload{
		Timestamp:  time.Now().UTC(),
		Protocol:   ProtoTCP,
		RemoteAddr: conn.RemoteAddr().String(),
		Body:       body,
	})
}

func (s *tcpServer) Stop(ctx context.Context) error {
	if s.ln == nil {
		return nil
	}
	close(s.closed)
	err := s.ln.Close()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	return err
}

func (s *tcpServer) BeginCase(caseID string)      { s.beginCase(caseID) }
func (s *tcpServer) CurrentPayloads() []Payload   { return s.currentPayloads() }
func (s *tcpServer) Payloads(id string) []Payload { return s.payloads(id) }
func (s *tcpServer) Addr() string                 { return s.addr }
func (s *tcpServer) Protocol() Protocol           { return ProtoTCP }
