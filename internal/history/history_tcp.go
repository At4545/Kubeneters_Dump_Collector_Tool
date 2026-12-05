package history

import (
  "context"
  "os"
  "path/filepath"
  "time"

  "github.com/openshift-tcpdump/openshift-tcpdump/internal/capture"
)

// TCPStart describes one pod of a capture that has just been started (read from the start response).
type TCPStart struct {
  CaptureID  string
  Cluster    string
  Owner      string
  Namespace  string // namespace of the TARGET pod (openshift-ingress for router pods)
  Deployment string
  Pod        string
  IsRouter   bool
  Status     string
  Error      string
}

// RecordTCPStart creates the history record of a TCP capture pod. The capture code does not know which user started a
// capture, so this is called by the wrapper around the start handler, where the user is known.
func (s *Store) RecordTCPStart(t TCPStart) {
  s.Put(Record{
    Key: KeyFor(KindTCP, t.CaptureID, t.Pod), JobID: t.CaptureID, Kind: KindTCP, Cluster: t.Cluster, Owner: t.Owner,
    Namespace: t.Namespace, Deployment: t.Deployment, Pod: t.Pod, IsRouter: t.IsRouter,
    Status: t.Status, Error: t.Error, StartedAt: s.now(),
  })
}

func shortID(id string) string {
  if len(id) > 8 {
    return id[:8]
  }
  return id
}

// dirSize adds up the capture files (the .metadata.json bookkeeping file is not part of the download).
func dirSize(dir string) int64 {
  entries, err := os.ReadDir(dir)
  if err != nil {
    return 0
  }
  var n int64
  for _, e := range entries {
    if e.IsDir() || e.Name() == ".metadata.json" {
      continue
    }
    if info, err := e.Info(); err == nil {
      n += info.Size()
    }
  }
  return n
}

// syncTCP copies the current state of every TCP pod the capture manager knows into the matching history record.
// It never creates records (ownership is only known at start time) and returns the keys it saw.
func (s *Store) syncTCP(views []capture.HistoryPodView) map[string]bool {
  seen := make(map[string]bool, len(views))
  for _, v := range views {
    key := KeyFor(KindTCP, v.SessionID, v.TargetPod)
    seen[key] = true
    v := v
    s.Update(key, func(r *Record) {
      r.Status, r.Extraction, r.Error = v.Status, v.ExtractionStatus, v.Error
      r.IsRouter = v.IsRouterPod
      if !v.StartedAt.IsZero() {
        r.StartedAt = v.StartedAt
      }
      if v.TargetNamespace != "" {
        r.Namespace = v.TargetNamespace
      }
      if v.Deployment != "" {
        r.Deployment = v.Deployment
      }
      if IsTerminal(KindTCP, r.Status, r.Extraction) {
        if !v.CompletedAt.IsZero() {
          r.FinishedAt = v.CompletedAt
        }
      } else {
        r.FinishedAt = time.Time{}
      }
      if v.ExtractionStatus == capture.ExtractionExtracted && v.PVCPath != "" {
        r.FilePath = v.PVCPath
        r.FileName = "capture-" + v.TargetPod + "-" + shortID(v.SessionID) + ".zip"
        if r.SizeBytes == 0 {
          r.SizeBytes = dirSize(filepath.Clean(v.PVCPath))
        }
      }
    })
  }
  return seen
}

// mirrorTCP polls the capture manager. After the first pass, unfinished TCP records that the manager does not know
// (the backend restarted and lost the session) are marked as failed.
func (s *Store) mirrorTCP(ctx context.Context, cm *capture.CaptureManager, every time.Duration) {
  first := true
  t := time.NewTicker(every)
  defer t.Stop()
  for {
    seen := s.syncTCP(cm.HistorySnapshot())
    if first {
      first = false
      s.ReconcileTCP(seen)
    }
    select {
    case <-ctx.Done():
      return
    case <-t.C:
    }
  }
}


