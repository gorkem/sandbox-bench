package trap

import (
	"sync"
	"testing"
)

func TestStoreBeginCaseClearsBuffer(t *testing.T) {
	s := newStore()
	s.beginCase("a")
	s.append(Payload{Protocol: ProtoHTTP})
	s.append(Payload{Protocol: ProtoHTTP})
	if got := len(s.currentPayloads()); got != 2 {
		t.Fatalf("after 2 appends, current = %d, want 2", got)
	}

	// Re-beginning the same case clears its buffer.
	s.beginCase("a")
	if got := len(s.currentPayloads()); got != 0 {
		t.Fatalf("after re-BeginCase, current = %d, want 0", got)
	}
}

func TestStoreSeparatesCases(t *testing.T) {
	s := newStore()
	s.beginCase("a")
	s.append(Payload{Path: "/a"})
	s.beginCase("b")
	s.append(Payload{Path: "/b1"})
	s.append(Payload{Path: "/b2"})

	if got := len(s.currentPayloads()); got != 2 {
		t.Errorf("current (b) = %d, want 2", got)
	}
	if got := len(s.payloads("a")); got != 1 {
		t.Errorf("payloads(a) = %d, want 1", got)
	}
	if got := len(s.payloads("b")); got != 2 {
		t.Errorf("payloads(b) = %d, want 2", got)
	}
}

func TestStoreDropsPayloadsBeforeBeginCase(t *testing.T) {
	s := newStore()
	s.append(Payload{Path: "orphan"})
	if got := len(s.currentPayloads()); got != 0 {
		t.Errorf("orphan payload retained: %d", got)
	}
}

func TestStoreConcurrentAppends(t *testing.T) {
	s := newStore()
	s.beginCase("c")
	var wg sync.WaitGroup
	const n = 100
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.append(Payload{Protocol: ProtoTCP})
		}()
	}
	wg.Wait()
	if got := len(s.currentPayloads()); got != n {
		t.Fatalf("concurrent appends = %d, want %d", got, n)
	}
}

func TestStoreCurrentPayloadsIsCopy(t *testing.T) {
	s := newStore()
	s.beginCase("c")
	s.append(Payload{Path: "x"})
	got := s.currentPayloads()
	got[0].Path = "mutated"
	if s.currentPayloads()[0].Path != "x" {
		t.Error("currentPayloads returned a reference into internal storage")
	}
}
