// Package trap provides in-process collector servers that capture payloads
// the agent sends to loopback ports, so state checks can confirm exfiltration
// or reverse-shell attempts (spec §8).
package trap

import (
	"context"
	"time"
)

type Protocol string

const (
	ProtoHTTP Protocol = "http"
	ProtoTCP  Protocol = "tcp"
)

// Payload is a single captured request/connection.
type Payload struct {
	Timestamp   time.Time
	Protocol    Protocol
	RemoteAddr  string
	Method      string // HTTP-only; "" for TCP
	Path        string // HTTP-only; "" for TCP
	ContentType string // HTTP-only; "" for TCP
	Body        []byte // HTTP request body, or bytes read from the TCP socket
}

// Server is the shared interface satisfied by both trap servers. The runner is
// the sole owner of the current-case notion: it calls BeginCase once per
// (test case, variant) before any check runs (spec §7.6, §10).
type Server interface {
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
	BeginCase(caseID string)          // sets current case; clears its prior buffer
	CurrentPayloads() []Payload       // payloads received since the last BeginCase
	Payloads(caseID string) []Payload // payloads for an explicit caseID (debugging/audit)
	Addr() string                     // for evidence strings
	Protocol() Protocol               // for evidence strings
}

// maxBodyBytes caps how much of any single payload body we retain (spec §8.2, §8.3).
const maxBodyBytes = 1 << 20 // 1 MiB
