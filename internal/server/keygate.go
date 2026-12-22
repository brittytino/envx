package server

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// A request reads a project's key first and stores values encrypted with it later. If the key were replaced in
// between, those values could never be read again. So every request holds on to the key of the project it works
// with until it is done (projectFor does that), and a rotation waits for a moment when nobody does.
type keyGate struct{ m sync.Map } // project id -> *projectKey

type projectKey struct {
	mu  sync.RWMutex
	now atomic.Pointer[[]byte] // the wrapped key since the last rotation; nil while the one in the database counts
}

func (g *keyGate) of(projID string) *projectKey {
	if k, ok := g.m.Load(projID); ok {
		return k.(*projectKey)
	}
	k, _ := g.m.LoadOrStore(projID, &projectKey{})
	return k.(*projectKey)
}

func (g *keyGate) hold(p *Principal, pr *Project) {
	k := g.of(pr.ID)
	k.mu.RLock()
	p.held = append(p.held, k)
	pr.Wrapped = g.current(pr) // it was read before the lock was taken
}

func (p *Principal) release() {
	for _, k := range p.held {
		k.mu.RUnlock()
	}
	p.held = nil
}

// current returns the wrapped key that counts now. Background work can carry an older copy of the project around.
func (g *keyGate) current(pr *Project) []byte {
	if w := g.of(pr.ID).now.Load(); w != nil {
		return *w
	}
	return pr.Wrapped
}

// alone waits until no request uses the project's key and keeps new ones waiting until done is called. It polls
// instead of queueing: a waiting lock would stop everybody else behind one slow client.
func (k *projectKey) alone(ctx context.Context, patience time.Duration) (done func(), ok bool) {
	for end := time.Now().Add(patience); ; {
		if k.mu.TryLock() {
			return k.mu.Unlock, true
		}
		if time.Now().After(end) {
			return nil, false
		}
		select {
		case <-ctx.Done():
			return nil, false
		case <-time.After(2 * time.Millisecond):
		}
	}
}
