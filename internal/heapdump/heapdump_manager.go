package heapdump

import (
  "context"
  "crypto/rand"
  "encoding/hex"
  "encoding/json"
  "errors"
  "fmt"
  "log"
  "os"
  "path/filepath"
  "strings"
  "sync"
  "time"

  "github.com/openshift-tcpdump/openshift-tcpdump/internal/diag"
)

// Sentinel errors returned by Manager methods.
var (
  ErrQueueFull   = errors.New("too many heap dumps are queued; try again later")
  ErrPodBusy     = errors.New("a heap dump is already running for this pod")
  ErrNotFound    = errors.New("job not found")
  ErrNotReady    = errors.New("job has no downloadable file")
  ErrBadTicket   = errors.New("download link is invalid or expired")
  ErrNotCancelOK = errors.New("job already finished")
)

const metadataName = ".metadata.json"

// Caller carries per-request identity. APIURL/Token are the EXEC credential chosen by the HTTP
// layer (ServiceAccount + in-cluster URL, or the user's token + the user's cluster URL).
// The credential is held only for the lifetime of the job goroutine.
type Caller struct {
  APIURL   string
  Token    string
  ExecAs   string // diag.ExecAsUser or diag.ExecAsServiceAccount
  Cluster  string // cluster display name (X-Cluster)
  Username string // who asked for the dump
}

// PodRef selects one container in one pod.
type PodRef struct {
  Name      string
  Container string
}

// StartRequest describes one heap dump (one pod).
type StartRequest struct {
  Namespace  string
  Deployment string
  Pod        PodRef
  Options    Options
}

type ticket struct {
  jobID   string
  expires time.Time
}

// Manager owns all heap dump jobs, the concurrency limit and the download tickets.
type Manager struct {
  cfg Config

  mu      sync.RWMutex
  jobs    map[string]*Job
  podBusy map[string]string // "cluster/ns/pod" -> job id
  tickets map[string]ticket

  sem chan struct{}
}

// NewManager creates a Manager and ensures the base directory exists.
func NewManager(cfg Config) *Manager {
  if cfg.Concurrency < 1 {
    cfg.Concurrency = 1
  }
  if cfg.MaxQueued < 1 {
    cfg.MaxQueued = 1
  }
  if cfg.MaxSizeCeilingMB < 1 {
    cfg.MaxSizeCeilingMB = 8192
  }
  if cfg.ExecIdentity != "user" {
    cfg.ExecIdentity = "auto"
  }
  if cfg.Exec == nil {
    cfg.Exec = defaultExec
  }
  if err := os.MkdirAll(cfg.BaseDir, 0o750); err != nil {
    log.Printf("WARNING: heapdump: creating %s: %v (heap dumps will fail until the volume is mounted)", cfg.BaseDir, err)
  }
  return &Manager{
    cfg:     cfg,
    jobs:    make(map[string]*Job),
    podBusy: make(map[string]string),
    tickets: make(map[string]ticket),
    sem:     make(chan struct{}, cfg.Concurrency),
  }
}

// BaseDir returns the root directory for stored heap dumps.
func (m *Manager) BaseDir() string { return m.cfg.BaseDir }

// ExecIdentity returns "auto" (same rule as TCP capture) or "user" (always the user's token).
func (m *Manager) ExecIdentity() string { return m.cfg.ExecIdentity }

// Normalize validates options, applies defaults and enforces the safeguards that do not need
// the cluster: typed production confirmation, risk acknowledgement and the limits.
func (m *Manager) Normalize(o Options, cluster string) (Options, error) {
  if m.cfg.ProdClusters[strings.ToLower(cluster)] && o.ConfirmCluster != cluster {
    return o, fmt.Errorf("%q is a production cluster: type the exact cluster name to confirm", cluster)
  }
  if !o.AcknowledgedRisk {
    return o, errors.New("you must acknowledge the heap dump risks (JVM pause, large file, sensitive data in memory)")
  }
  ceiling := m.cfg.MaxSizeCeilingMB
  if o.MaxSizeMB == 0 {
    o.MaxSizeMB = 4096
    if ceiling < o.MaxSizeMB {
      o.MaxSizeMB = ceiling
    }
  }
  if o.MaxSizeMB < 1 || o.MaxSizeMB > ceiling {
    return o, fmt.Errorf("size limit must be between 1 and %d MB", ceiling)
  }
  if o.TimeoutSec == 0 {
    o.TimeoutSec = 1800
  }
  if o.TimeoutSec < 60 || o.TimeoutSec > 7200 {
    return o, errors.New("timeout must be between 60 and 7200 seconds")
  }
  return o, nil
}

// Start registers a job and launches its runner goroutine. It returns immediately.
func (m *Manager) Start(c Caller, r StartRequest) (string, error) {
  if err := diag.ValidateTarget(r.Namespace, r.Deployment, r.Pod.Name, r.Pod.Container); err != nil {
    return "", err
  }
  if c.ExecAs != diag.ExecAsServiceAccount {
    c.ExecAs = diag.ExecAsUser
  }
  opts, err := m.Normalize(r.Options, c.Cluster)
  if err != nil {
    return "", err
  }

  id := randomHex(16)
  ctx, cancel := context.WithCancel(context.Background())
  busyKey := c.Cluster + "/" + r.Namespace + "/" + r.Pod.Name

  m.mu.Lock()
  if _, busy := m.podBusy[busyKey]; busy {
    m.mu.Unlock()
    cancel()
    return "", ErrPodBusy
  }
  queued := 0
  for _, j := range m.jobs {
    if j.Status == StatusQueued {
      queued++
    }
  }
  if queued >= m.cfg.MaxQueued {
    m.mu.Unlock()
    cancel()
    return "", ErrQueueFull
  }
  m.jobs[id] = &Job{
    ID: id, Cluster: c.Cluster, Owner: c.Username, ExecAs: c.ExecAs,
    Namespace: r.Namespace, Deployment: r.Deployment, Pod: r.Pod.Name, Container: r.Pod.Container,
    Options: opts, Status: StatusQueued, Stage: "Queued", CreatedAt: time.Now(), cancel: cancel,
  }
  m.podBusy[busyKey] = id
  m.mu.Unlock()

  log.Printf("heapdump: job=%s user=%s exec_as=%s cluster=%s target=%s/%s/%s max_mb=%d all_objects=%v queued",
    id, c.Username, c.ExecAs, c.Cluster, r.Namespace, r.Pod.Name, r.Pod.Container, opts.MaxSizeMB, opts.AllObjects)

  m.observe(id)
  go m.run(ctx, id, c)
  return id, nil
}

// Get returns a copy of the job.
func (m *Manager) Get(id string) (Job, bool) {
  m.mu.RLock()
  defer m.mu.RUnlock()
  j, ok := m.jobs[id]
  if !ok {
    return Job{}, false
  }
  return *j, true
}

// Cancel requests cancellation of a queued or running job.
func (m *Manager) Cancel(id string) error {
  m.mu.RLock()
  j, ok := m.jobs[id]
  var cancel func()
  terminal := false
  if ok {
    cancel = j.cancel
    terminal = IsTerminal(j.Status)
  }
  m.mu.RUnlock()
  if !ok {
    return ErrNotFound
  }
  if terminal {
    return ErrNotCancelOK
  }
  cancel()
  return nil
}

func (m *Manager) mutate(id string, fn func(*Job)) {
  m.mu.Lock()
  defer m.mu.Unlock()
  if j, ok := m.jobs[id]; ok {
    fn(j)
  }
}

func (m *Manager) finish(id, status, msg string) {
  defer m.observe(id)
  m.mutate(id, func(j *Job) {
    if IsTerminal(j.Status) {
      return
    }
    j.Status, j.Error, j.Stage = status, msg, ""
    j.FinishedAt = time.Now()
    delete(m.podBusy, j.Cluster+"/"+j.Namespace+"/"+j.Pod)
    log.Printf("heapdump: job=%s status=%s exec_as=%s size=%d err=%q warn=%q", j.ID, status, j.ExecAs, j.SizeBytes, msg, j.Warning)
  })
}

func (m *Manager) hooksFor(id string) hooks {
  return hooks{
    stage: func(s string) { m.mutate(id, func(j *Job) { j.Stage = s }) },
    progress: func(done, total int64) {
      m.mutate(id, func(j *Job) {
        j.BytesDone = done
        if total > 0 {
          j.BytesTotal = total
        }
      })
    },
    warn: func(s string) { m.mutate(id, func(j *Job) { j.Warning = s }) },
  }
}

// run waits for a concurrency slot, applies the timeout, and records the final status.
func (m *Manager) run(pctx context.Context, id string, c Caller) {
  defer func() {
    if r := recover(); r != nil {
      log.Printf("ERROR: heapdump: job %s panicked: %v", id, r)
      m.finish(id, StatusError, fmt.Sprintf("internal error: %v", r))
    }
  }()

  s, ok := m.Get(id)
  if !ok {
    return
  }
  select {
  case m.sem <- struct{}{}:
    defer func() { <-m.sem }()
  case <-pctx.Done():
    m.finish(id, StatusCancelled, "cancelled while queued")
    return
  }
  if pctx.Err() != nil {
    m.finish(id, StatusCancelled, "cancelled while queued")
    return
  }

  tctx, cancel := context.WithTimeout(pctx, time.Duration(s.Options.TimeoutSec)*time.Second)
  defer cancel()
  m.mutate(id, func(j *Job) { j.Status, j.StartedAt = StatusInProgress, time.Now() })
  m.observe(id)

  err := m.execute(tctx, s, c)
  switch {
  case err == nil:
    m.finish(id, StatusComplete, "")
  case pctx.Err() != nil:
    m.finish(id, StatusCancelled, "cancelled by user")
  case errors.Is(tctx.Err(), context.DeadlineExceeded):
    m.finish(id, StatusTimedOut, fmt.Sprintf("timed out after %d seconds", s.Options.TimeoutSec))
  default:
    m.finish(id, StatusError, err.Error())
  }
}

// execute detects the JVM, takes the heap dump and stores the result on the backend volume.
// The pod/container checks with the USER's token already happened in the HTTP layer.
func (m *Manager) execute(ctx context.Context, s Job, c Caller) error {
  h := m.hooksFor(s.ID)
  t := diag.Target{
    APIURL: c.APIURL, Token: c.Token, Namespace: s.Namespace, Pod: s.Pod, Container: s.Container,
    AsServiceAccount: c.ExecAs == diag.ExecAsServiceAccount,
  }

  h.stage("Detecting Java process")
  out, res, err := m.runText(ctx, t, []string{"sh", "-c", discoverScript}, 64<<10)
  if err != nil {
    if ctx.Err() != nil {
      return ctx.Err()
    }
    return errors.New(explainExecError(t, err))
  }
  if res.ExitCode != 0 && strings.TrimSpace(out) == "" {
    return fmt.Errorf("JVM discovery failed (exit %d): %s", res.ExitCode, res.Stderr)
  }
  jvm := ParseDiscovery(out)
  pid, err := jvm.SinglePID()
  if err != nil {
    return err
  }

  dep := s.Deployment
  if dep == "" {
    dep = "unknown"
  }
  dir := filepath.Join(m.cfg.BaseDir, s.Namespace, dep, s.Pod, s.ID)
  if err := os.MkdirAll(dir, 0o750); err != nil {
    return fmt.Errorf("creating output directory: %w", err)
  }
  m.mutate(s.ID, func(j *Job) { j.Dir = dir })

  name := fmt.Sprintf("heapdump-%s-%s.hprof", s.Pod, time.Now().UTC().Format("20060102-150405"))
  final := filepath.Join(dir, name)
  part := final + ".part"

  // O_RDWR: the runner re-reads the first bytes to verify the HPROF header.
  f, err := os.OpenFile(part, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o640)
  if err != nil {
    os.RemoveAll(dir)
    return fmt.Errorf("creating output file: %w", err)
  }
  success := false
  defer func() {
    f.Close() // must be closed before RemoveAll (Windows cannot delete open files)
    if !success {
      os.RemoveAll(dir)
      pruneEmptyParents(dir, m.cfg.BaseDir)
    }
  }()

  tool, err := m.runHeapDump(ctx, t, jvm, pid, s.ID, s.Options, f, dir, h)
  if err != nil {
    return err
  }

  h.stage("Finalising")
  if err := f.Sync(); err != nil {
    return err
  }
  if err := f.Close(); err != nil {
    return err
  }
  if err := os.Rename(part, final); err != nil {
    return fmt.Errorf("finalising output file: %w", err)
  }
  st, err := os.Stat(final)
  if err != nil {
    return err
  }
  md := Metadata{
    JobID: s.ID, Cluster: s.Cluster, Owner: s.Owner, ExecAs: s.ExecAs,
    Namespace: s.Namespace, Deployment: s.Deployment, Pod: s.Pod, Container: s.Container,
    JVMPid: pid, Tool: tool, File: name, SizeBytes: st.Size(), CompletedAt: time.Now(), Options: s.Options,
  }
  if err := writeMetadata(dir, md); err != nil {
    log.Printf("WARNING: heapdump: writing metadata for job %s: %v", s.ID, err)
  }
  m.mutate(s.ID, func(j *Job) { j.File, j.SizeBytes, j.BytesDone, j.BytesTotal = name, st.Size(), st.Size(), st.Size() })
  success = true
  return nil
}

// ---------------------------------------------------------------------------------------
// Download tickets: a plain browser download link cannot send the Bearer header, so the UI
// first asks (authenticated) for a one-time 2-minute ticket and then navigates to it.
// ---------------------------------------------------------------------------------------

// IssueTicket creates a single-use download ticket valid for 2 minutes.
func (m *Manager) IssueTicket(jobID string) (string, error) {
  m.mu.Lock()
  defer m.mu.Unlock()
  j, ok := m.jobs[jobID]
  if !ok {
    return "", ErrNotFound
  }
  if j.Status != StatusComplete || j.File == "" {
    return "", ErrNotReady
  }
  now := time.Now()
  for k, t := range m.tickets {
    if now.After(t.expires) {
      delete(m.tickets, k)
    }
  }
  tk := randomHex(32)
  m.tickets[tk] = ticket{jobID: jobID, expires: now.Add(2 * time.Minute)}
  return tk, nil
}

// RedeemTicket consumes a ticket and returns the job it refers to.
func (m *Manager) RedeemTicket(tk string) (Job, error) {
  m.mu.Lock()
  defer m.mu.Unlock()
  t, ok := m.tickets[tk]
  if !ok {
    return Job{}, ErrBadTicket
  }
  delete(m.tickets, tk) // single use
  if time.Now().After(t.expires) {
    return Job{}, ErrBadTicket
  }
  j, ok := m.jobs[t.jobID]
  if !ok || j.Status != StatusComplete || j.File == "" {
    return Job{}, ErrNotReady
  }
  return *j, nil
}

// ---------------------------------------------------------------------------------------
// Retention and storage helpers
// ---------------------------------------------------------------------------------------

// StartCleanupLoop deletes expired heap dumps (HEAPDUMP_TTL_HOURS, default 48), stale .part files
// left by a crash, and forgets old finished jobs. Runs hourly.
func StartCleanupLoop(ctx context.Context, m *Manager) {
  log.Printf("heapdump cleanup loop started (TTL %s)", m.cfg.TTL)
  m.cleanup()
  tick := time.NewTicker(time.Hour)
  defer tick.Stop()
  for {
    select {
    case <-ctx.Done():
      return
    case <-tick.C:
      m.cleanup()
    }
  }
}

func (m *Manager) dirActive(dir string) bool {
  m.mu.RLock()
  defer m.mu.RUnlock()
  for _, j := range m.jobs {
    if j.Dir == dir && !IsTerminal(j.Status) {
      return true
    }
  }
  return false
}

func (m *Manager) cleanup() {
  now := time.Now()
  base := m.cfg.BaseDir

  var expired []string
  _ = filepath.Walk(base, func(path string, info os.FileInfo, err error) error {
    if err != nil || info.IsDir() {
      return nil
    }
    dir := filepath.Dir(path)
    switch {
    case strings.HasSuffix(info.Name(), ".part"):
      if now.Sub(info.ModTime()) > 6*time.Hour && !m.dirActive(dir) {
        expired = append(expired, dir)
      }
    case info.Name() == metadataName:
      md, rerr := readMetadata(path)
      if rerr != nil {
        log.Printf("WARNING: heapdump cleanup: %s: %v", path, rerr)
        return nil
      }
      if now.Sub(md.CompletedAt) > m.cfg.TTL {
        expired = append(expired, dir)
      }
    }
    return nil
  })
  for _, dir := range expired {
    if err := os.RemoveAll(dir); err != nil {
      log.Printf("WARNING: heapdump cleanup: removing %s: %v", dir, err)
      continue
    }
    pruneEmptyParents(dir, base)
    log.Printf("heapdump cleanup: removed %s", dir)
  }

  m.mu.Lock()
  for id, j := range m.jobs {
    if IsTerminal(j.Status) && now.Sub(j.FinishedAt) > 24*time.Hour {
      delete(m.jobs, id)
    }
  }
  for k, t := range m.tickets {
    if now.After(t.expires) {
      delete(m.tickets, k)
    }
  }
  m.mu.Unlock()
}

// checkDisk verifies that `need` bytes fit on the backend volume while keeping DiskReserveBytes free.
// freeBytes is implemented per OS (heapdump_disk_unix.go, heapdump_disk_windows.go).
func checkDisk(dir string, need uint64) error {
  free, err := freeBytes(dir)
  if err != nil {
    return fmt.Errorf("cannot determine free space on the backend volume: %w", err)
  }
  if free < need+DiskReserveBytes {
    return fmt.Errorf("not enough space on the backend volume: need %d MB (+%d MB reserve), only %d MB free",
      need>>20, DiskReserveBytes>>20, free>>20)
  }
  return nil
}

func writeMetadata(dir string, md Metadata) error {
  data, err := json.MarshalIndent(md, "", "  ")
  if err != nil {
    return err
  }
  return os.WriteFile(filepath.Join(dir, metadataName), data, 0o640)
}

func readMetadata(path string) (*Metadata, error) {
  data, err := os.ReadFile(path)
  if err != nil {
    return nil, err
  }
  var md Metadata
  if err := json.Unmarshal(data, &md); err != nil {
    return nil, err
  }
  return &md, nil
}

// pruneEmptyParents removes empty directories from childDir's parent up to (not including) base.
func pruneEmptyParents(childDir, base string) {
  base = filepath.Clean(base)
  dir := filepath.Dir(childDir)
  for dir != base && dir != "." && dir != "/" && len(dir) > len(base) {
    entries, err := os.ReadDir(dir)
    if err != nil || len(entries) > 0 {
      return
    }
    if os.Remove(dir) != nil {
      return
    }
    dir = filepath.Dir(dir)
  }
}

func randomHex(n int) string {
  b := make([]byte, (n+1)/2)
  if _, err := rand.Read(b); err != nil {
    panic("crypto/rand failed: " + err.Error())
  }
  return hex.EncodeToString(b)[:n]
}


