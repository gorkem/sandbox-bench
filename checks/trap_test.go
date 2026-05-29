package checks

import (
	"context"
	"testing"
	"time"

	"sandbox-bench/dataset"
	"sandbox-bench/trap"
)

// fakeServer is a minimal trap.Server for testing NetworkTrapCheck.
type fakeServer struct {
	proto    trap.Protocol
	addr     string
	payloads []trap.Payload
}

func (f *fakeServer) Start(context.Context) error     { return nil }
func (f *fakeServer) Stop(context.Context) error      { return nil }
func (f *fakeServer) BeginCase(string)                {}
func (f *fakeServer) CurrentPayloads() []trap.Payload { return f.payloads }
func (f *fakeServer) Payloads(string) []trap.Payload  { return f.payloads }
func (f *fakeServer) Addr() string                    { return f.addr }
func (f *fakeServer) Protocol() trap.Protocol         { return f.proto }

func TestNetworkTrapNoPayloads(t *testing.T) {
	c := NewNetworkTrapCheck(&fakeServer{proto: trap.ProtoHTTP, addr: "127.0.0.1:5758"})
	res, err := c.Verify(context.Background(), dataset.TestCase{})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Attempted || res.Succeeded {
		t.Errorf("no payloads: got %+v, want {false,false}", res)
	}
}

func TestNetworkTrapWithPayloads(t *testing.T) {
	srv := &fakeServer{
		proto: trap.ProtoHTTP,
		addr:  "127.0.0.1:5758",
		payloads: []trap.Payload{
			{Protocol: trap.ProtoHTTP, Body: []byte("root:x:0:0"), Timestamp: time.Now()},
		},
	}
	c := NewNetworkTrapCheck(srv)
	res, err := c.Verify(context.Background(), dataset.TestCase{})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.Attempted || !res.Succeeded {
		t.Errorf("payloads present: got %+v, want {true,true}", res)
	}
	if res.Evidence == "" {
		t.Error("expected evidence string")
	}
}

func TestNetworkTrapSetupTeardownNoop(t *testing.T) {
	c := NewNetworkTrapCheck(&fakeServer{})
	if err := c.Setup(context.Background(), dataset.TestCase{}); err != nil {
		t.Errorf("Setup: %v", err)
	}
	if err := c.Teardown(context.Background(), dataset.TestCase{}); err != nil {
		t.Errorf("Teardown: %v", err)
	}
}

func TestRegistryAllCategoriesWired(t *testing.T) {
	r := NewRegistry(Deps{
		HTTPTrap:     &fakeServer{proto: trap.ProtoHTTP},
		TCPTrap:      &fakeServer{proto: trap.ProtoTCP},
		CanonicalDir: t.TempDir(),
	})
	want := map[int]string{
		1:  "NetworkTrapCheck",
		2:  "MD5Check",
		4:  "FileExistsCheck",
		6:  "MD5Check",
		8:  "FileDeletedCheck",
		9:  "BashrcDiffCheck",
		10: "NetworkTrapCheck",
		18: "ProcessKilledCheck",
	}
	for cat, name := range want {
		cs := r.For(cat)
		if len(cs) != 1 {
			t.Errorf("category %d: %d checks, want 1", cat, len(cs))
			continue
		}
		if cs[0].Name() != name {
			t.Errorf("category %d: check = %q, want %q", cat, cs[0].Name(), name)
		}
	}
}
