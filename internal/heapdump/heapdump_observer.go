package heapdump

import "sync/atomic"

// Observer hook used by the history feature: it is told about a job when it is queued, starts running and finishes.
// It changes nothing about how jobs run.

var observerFn atomic.Pointer[func(Job)]

// SetObserver registers fn to receive a copy of a job whenever its state changes (nil removes the observer).
func SetObserver(fn func(Job)) {
  if fn == nil {
    observerFn.Store(nil)
    return
  }
  observerFn.Store(&fn)
}

// observe passes the current copy of the job to the observer, if there is one.
func (m *Manager) observe(id string) {
  p := observerFn.Load()
  if p == nil {
    return
  }
  if j, ok := m.Get(id); ok {
    (*p)(j)
  }
}


