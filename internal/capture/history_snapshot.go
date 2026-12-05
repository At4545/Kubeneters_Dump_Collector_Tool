package capture

import "time"

// HistoryPodView is a read-only copy of one pod of a capture session, for the history feature.
type HistoryPodView struct {
  SessionID        string
  Deployment       string
  TargetPod        string
  TargetNamespace  string
  CapturePod       string
  Status           string
  Error            string
  ExtractionStatus string
  PVCPath          string
  IsRouterPod      bool
  StartedAt        time.Time
  CompletedAt      time.Time
}

// HistorySnapshot copies the state of every pod of every session while holding the manager's read lock, so the
// caller can use it without racing the capture code.
func (m *CaptureManager) HistorySnapshot() []HistoryPodView {
  m.mu.RLock()
  defer m.mu.RUnlock()
  var out []HistoryPodView
  for _, s := range m.sessions {
    for _, p := range s.Pods {
      dep := p.TargetDeployment
      if dep == "" {
        dep = s.Deployment
      }
      ns := p.TargetNamespace
      if ns == "" {
        ns = s.Namespace
      }
      out = append(out, HistoryPodView{
        SessionID: s.ID, Deployment: dep, TargetPod: p.TargetPod, TargetNamespace: ns, CapturePod: p.CapturePodName,
        Status: p.Status, Error: p.Error, ExtractionStatus: p.ExtractionStatus, PVCPath: p.PVCPath,
        IsRouterPod: p.IsRouterPod, StartedAt: p.StartedAt, CompletedAt: p.CompletedAt,
      })
    }
  }
  return out
}


