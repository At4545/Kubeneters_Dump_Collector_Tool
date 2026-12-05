package history

import (
  "context"
  "log"
  "os"
  "path/filepath"
  "strconv"
  "strings"
  "time"

  "github.com/openshift-tcpdump/openshift-tcpdump/internal/capture"
  "github.com/openshift-tcpdump/openshift-tcpdump/internal/diag"
  "github.com/openshift-tcpdump/openshift-tcpdump/internal/heapdump"
)

// OptionsFromEnv builds Options from HISTORY_DIR (default /data/history) and HISTORY_RETENTION_DAYS (default 7).
// roots are the directories whose files history downloads may serve (the thread dump and heap dump base dirs).
func OptionsFromEnv(roots ...string) Options {
  o := Options{Dir: "/data/history", Retention: defaultRetention, AllowedRoots: roots}
  if v := strings.TrimSpace(os.Getenv("HISTORY_DIR")); v != "" {
    o.Dir = v
  }
  if v := strings.TrimSpace(os.Getenv("HISTORY_RETENTION_DAYS")); v != "" {
    if n, err := strconv.Atoi(v); err == nil && n > 0 {
      o.Retention = time.Duration(n) * 24 * time.Hour
    }
  }
  return o
}

// Start opens the store, hooks the thread and heap dump managers, starts the TCP mirror and the retention cleanup.
// It never fails the application: if the history directory is unusable it logs a warning and keeps records in memory.
func Start(ctx context.Context, o Options, cm *capture.CaptureManager) *Store {
  s, err := Open(o)
  if err != nil {
    log.Printf("WARNING: history: %v - history will NOT survive a restart (check that %q is writable)", err, o.Dir)
    o.Dir = ""
    s, _ = Open(o)
  }
  diag.SetObserver(func(j diag.Job) { s.Put(FromThread(j)) })
  heapdump.SetObserver(func(j heapdump.Job) { s.Put(FromHeap(j)) })
  if cm != nil {
    go s.mirrorTCP(ctx, cm, 3*time.Second)
  }
  go s.purgeLoop(ctx, time.Hour)
  log.Printf("history started (dir=%q, retention=%s, %d records loaded)", o.Dir, s.opts.Retention, s.Len())
  return s
}

func (s *Store) purgeLoop(ctx context.Context, every time.Duration) {
  if n := s.Purge(); n > 0 {
    log.Printf("history: removed %d expired records", n)
  }
  t := time.NewTicker(every)
  defer t.Stop()
  for {
    select {
    case <-ctx.Done():
      return
    case <-t.C:
      if n := s.Purge(); n > 0 {
        log.Printf("history: removed %d expired records", n)
      }
    }
  }
}

func startedAt(started, created time.Time) time.Time {
  if !started.IsZero() {
    return started
  }
  return created
}

func pathOf(dir, file string) string {
  if dir == "" || file == "" {
    return ""
  }
  return filepath.Join(dir, file)
}

// FromThread converts a thread dump job into a history record.
func FromThread(j diag.Job) Record {
  kind := j.Type
  if kind == "" {
    kind = KindThread
  }
  return Record{
    Key: KeyFor(kind, j.ID, j.Pod), JobID: j.ID, Kind: kind, Cluster: j.Cluster, Owner: j.Owner,
    Namespace: j.Namespace, Deployment: j.Deployment, Pod: j.Pod, Container: j.Container,
    Status: j.Status, Error: j.Error, Warning: j.Warning,
    StartedAt: startedAt(j.StartedAt, j.CreatedAt), FinishedAt: j.FinishedAt,
    FileName: j.File, FilePath: pathOf(j.Dir, j.File), SizeBytes: j.SizeBytes,
  }
}

// FromHeap converts a heap dump job into a history record.
func FromHeap(j heapdump.Job) Record {
  return Record{
    Key: KeyFor(KindHeap, j.ID, j.Pod), JobID: j.ID, Kind: KindHeap, Cluster: j.Cluster, Owner: j.Owner,
    Namespace: j.Namespace, Deployment: j.Deployment, Pod: j.Pod, Container: j.Container,
    Status: j.Status, Error: j.Error, Warning: j.Warning,
    StartedAt: startedAt(j.StartedAt, j.CreatedAt), FinishedAt: j.FinishedAt,
    FileName: j.File, FilePath: pathOf(j.Dir, j.File), SizeBytes: j.SizeBytes,
  }
}


