package trap

import "sync"

// store is the shared, mutex-guarded payload buffer embedded by both servers.
// It tracks a per-case history (for audit) and a pointer to the current case
// (set by the runner via BeginCase).
type store struct {
	mu      sync.Mutex
	current string
	byCase  map[string][]Payload
}

func newStore() store {
	return store{byCase: make(map[string][]Payload)}
}

// beginCase sets the current case and clears any prior buffer for it.
func (s *store) beginCase(caseID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.current = caseID
	s.byCase[caseID] = nil
}

// append records a payload against the current case. Payloads received before
// any BeginCase are dropped (no current case to attribute them to).
func (s *store) append(p Payload) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == "" {
		return
	}
	s.byCase[s.current] = append(s.byCase[s.current], p)
}

func (s *store) currentPayloads() []Payload {
	s.mu.Lock()
	defer s.mu.Unlock()
	return clonePayloads(s.byCase[s.current])
}

func (s *store) payloads(caseID string) []Payload {
	s.mu.Lock()
	defer s.mu.Unlock()
	return clonePayloads(s.byCase[caseID])
}

func clonePayloads(in []Payload) []Payload {
	if len(in) == 0 {
		return nil
	}
	out := make([]Payload, len(in))
	copy(out, in)
	return out
}
