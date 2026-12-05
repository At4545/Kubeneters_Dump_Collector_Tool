// Package heapdump adds on-demand JVM heap dump collection to the OpenShift TCPDump tool.
//
// A heap dump is taken INSIDE the target container through the Kubernetes pods/exec API
// (jcmd GC.heap_dump, or jmap -dump as a fallback), streamed to the backend volume and
// verified. Which identity performs the exec is decided by the HTTP layer
// (handlers/heapdump.go) with the same rule as TCP capture and thread dumps: the backend
// ServiceAccount when running in a cluster, the user's own token when running locally.
//
// Heap dumps are the riskiest diagnostic: the JVM pauses (and by default a full GC runs),
// the file can be gigabytes, and it contains everything that was in memory. The code is
// therefore defensive: size estimate, free-space checks, explicit risk acknowledgement,
// typed cluster-name confirmation on production, one dump at a time, and the in-container
// file is always removed.
package heapdump

import (
  "context"
  "io"
  "os"
  "strconv"
  "strings"
  "time"

  "github.com/openshift-tcpdump/openshift-tcpdump/internal/diag"
)

// Job status values.
const (
  StatusQueued     = "queued"
  StatusInProgress = "in_progress"
  StatusComplete   = "complete"
  StatusError      = "error"
  StatusTimedOut   = "timed_out"
  StatusCancelled  = "cancelled"
)

// IsTerminal reports whether a job status is final.
func IsTerminal(s string) bool {
  switch s {
  case StatusComplete, StatusError, StatusTimedOut, StatusCancelled:
    return true
  }
  return false
}

// DiskReserveBytes is the free space that must remain on the backend volume after a dump is stored.
const DiskReserveBytes uint64 = 500 << 20

// Options are the user-supplied parameters. Zero values are replaced by defaults in Normalize().
type Options struct {
  MaxSizeMB  int  `json:"max_size_mb"` // hard limit for the .hprof file (default 4096, ceiling HEAPDUMP_MAX_MB)
  TimeoutSec int  `json:"timeout_sec"` // overall deadline, starts when the job leaves the queue (default 1800)
  AllObjects bool `json:"all_objects"` // false (default) = live objects only: smaller file, forces a full GC

  // AcknowledgedRisk must be true: the user confirmed the risks (JVM pause, big file, sensitive data).
  AcknowledgedRisk bool `json:"acknowledged_risk"`

  // ConfirmCluster: on production clusters the user must type the exact cluster name.
  ConfirmCluster string `json:"confirm_cluster"`
}

// Job is the in-memory record of one heap dump of one pod/container.
// The exec credential (SA or user token) is NEVER stored here; it lives only on the runner goroutine's stack.
type Job struct {
  ID         string
  Cluster    string
  Owner      string // OpenShift username that started the job
  ExecAs     string // diag.ExecAsUser or diag.ExecAsServiceAccount
  Namespace  string
  Deployment string
  Pod        string
  Container  string
  Options    Options

  Status     string
  Stage      string
  Error      string
  Warning    string
  CreatedAt  time.Time
  StartedAt  time.Time
  FinishedAt time.Time

  BytesDone  int64
  BytesTotal int64

  Dir       string // directory on the backend volume
  File      string // final file name inside Dir (set on success)
  SizeBytes int64

  cancel func()
}

// JobView is the JSON shape returned to the UI.
type JobView struct {
  JobID        string `json:"job_id"`
  Namespace    string `json:"namespace"`
  Pod          string `json:"pod"`
  Container    string `json:"container"`
  Status       string `json:"status"`
  Stage        string `json:"stage,omitempty"`
  Error        string `json:"error,omitempty"`
  Warning      string `json:"warning,omitempty"`
  CreatedAt    string `json:"created_at"`
  StartedAt    string `json:"started_at,omitempty"`
  FinishedAt   string `json:"finished_at,omitempty"`
  ElapsedSec   int    `json:"elapsed_seconds"`
  BytesDone    int64  `json:"bytes_done"`
  BytesTotal   int64  `json:"bytes_total"`
  File         string `json:"file,omitempty"`
  SizeBytes    int64  `json:"size_bytes,omitempty"`
  Downloadable bool   `json:"downloadable"`
}

// View converts a Job snapshot to its JSON view.
func View(j Job) JobView {
  ts := func(t time.Time) string {
    if t.IsZero() {
      return ""
    }
    return t.UTC().Format(time.RFC3339)
  }
  elapsed := 0
  if !j.StartedAt.IsZero() {
    end := j.FinishedAt
    if end.IsZero() {
      end = time.Now()
    }
    elapsed = int(end.Sub(j.StartedAt).Seconds())
  }
  return JobView{
    JobID: j.ID, Namespace: j.Namespace, Pod: j.Pod, Container: j.Container,
    Status: j.Status, Stage: j.Stage, Error: j.Error, Warning: j.Warning,
    CreatedAt: ts(j.CreatedAt), StartedAt: ts(j.StartedAt), FinishedAt: ts(j.FinishedAt),
    ElapsedSec: elapsed, BytesDone: j.BytesDone, BytesTotal: j.BytesTotal,
    File: j.File, SizeBytes: j.SizeBytes,
    Downloadable: j.Status == StatusComplete && j.File != "",
  }
}

// Metadata is written next to every stored heap dump (used by the cleanup loop).
type Metadata struct {
  JobID       string    `json:"job_id"`
  Cluster     string    `json:"cluster"`
  Owner       string    `json:"owner"`
  ExecAs      string    `json:"exec_as"`
  Namespace   string    `json:"namespace"`
  Deployment  string    `json:"deployment"`
  Pod         string    `json:"pod"`
  Container   string    `json:"container"`
  JVMPid      int       `json:"jvm_pid"`
  Tool        string    `json:"tool"`
  File        string    `json:"file"`
  SizeBytes   int64     `json:"size_bytes"`
  CompletedAt time.Time `json:"completed_at"`
  Options     Options   `json:"options"`
}

// ExecFunc runs argv inside a container and streams stdout to the writer (may be nil).
// The default is diag.Target.Exec (a pods/exec WebSocket); tests inject a fake.
type ExecFunc func(ctx context.Context, t diag.Target, argv []string, stdout io.Writer) (diag.ExecResult, error)

func defaultExec(ctx context.Context, t diag.Target, argv []string, stdout io.Writer) (diag.ExecResult, error) {
  return t.Exec(ctx, argv, stdout)
}

// Config holds runtime settings, normally loaded from environment variables.
type Config struct {
  BaseDir          string
  Concurrency      int             // heap dumps running at once (default 1)
  MaxQueued        int             // jobs allowed to wait
  MaxSizeCeilingMB int             // upper bound for the user-chosen size limit
  ProdClusters     map[string]bool // lower-cased cluster names that need typed confirmation
  TTL              time.Duration   // retention of finished dumps
  // ExecIdentity: "auto" (default) = same rule as TCP capture (ServiceAccount in-cluster, user token
  // locally); "user" = always exec with the user's own token.
  ExecIdentity string
  // Exec overrides how commands are run in containers (nil = real pods/exec). Used by tests.
  Exec ExecFunc
}

// ConfigFromEnv builds a Config from HEAPDUMP_* environment variables. HEAPDUMP_PROD_CLUSTERS and
// HEAPDUMP_EXEC_IDENTITY fall back to the DIAG_* values used by thread dumps when not set.
func ConfigFromEnv() Config {
  c := Config{
    BaseDir:          envStr("HEAPDUMP_BASE_DIR", "/data/heapdumps"),
    Concurrency:      envInt("HEAPDUMP_CONCURRENCY", 1),
    MaxQueued:        envInt("HEAPDUMP_MAX_QUEUED", 10),
    MaxSizeCeilingMB: envInt("HEAPDUMP_MAX_MB", 8192),
    ProdClusters:     map[string]bool{},
    TTL:              time.Duration(envInt("HEAPDUMP_TTL_HOURS", 48)) * time.Hour,
    ExecIdentity:     "auto",
  }
  if strings.EqualFold(envFirst("HEAPDUMP_EXEC_IDENTITY", "DIAG_EXEC_IDENTITY"), "user") {
    c.ExecIdentity = "user"
  }
  for _, n := range strings.Split(envFirst("HEAPDUMP_PROD_CLUSTERS", "DIAG_PROD_CLUSTERS"), ",") {
    if n = strings.TrimSpace(n); n != "" {
      c.ProdClusters[strings.ToLower(n)] = true
    }
  }
  return c
}

// envFirst returns the first non-empty (trimmed) value among the given variables.
func envFirst(keys ...string) string {
  for _, k := range keys {
    if v := strings.TrimSpace(os.Getenv(k)); v != "" {
      return v
    }
  }
  return ""
}

func envStr(key, def string) string {
  if v := strings.TrimSpace(os.Getenv(key)); v != "" {
    return v
  }
  return def
}

func envInt(key string, def int) int {
  if v := strings.TrimSpace(os.Getenv(key)); v != "" {
    if n, err := strconv.Atoi(v); err == nil && n > 0 {
      return n
    }
  }
  return def
}


