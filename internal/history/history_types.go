// Package history keeps a persistent, per-user record of every dump collection (thread dumps, heap dumps and TCP
// captures) and serves it to the portal's History tab.
//
// It does not run or change any collection. It only OBSERVES them:
//   - thread and heap dump managers call an observer hook when a job is queued, starts and finishes;
//   - TCP capture sessions are mirrored from the capture manager by a small background poller;
//   - TCP records are created when the capture start request returns (that is where the requesting user is known).
//
// One small JSON file is written per job under the history directory (default /data/history), so the list survives
// a backend restart. Records are kept for a retention period (default 7 days) and are only ever shown to the user
// who started the job, on the cluster it was started on.
package history

import "time"

// Kinds of collection.
const (
  KindThread = "thread"
  KindHeap   = "heap"
  KindTCP    = "tcp"
)

// Status groups used for filtering and for the status badge. They match the labels the portal shows.
const (
  GroupPending   = "pending"
  GroupRunning   = "running"
  GroupCompleted = "completed"
  GroupFailed    = "failed"
  GroupCancelled = "cancelled"
)

// Record is what is stored on disk for one collection of one pod.
type Record struct {
  Key        string    `json:"key"`     // unique: the job id (thread/heap) or "<capture id>|<pod>" (TCP)
  JobID      string    `json:"job_id"`  // the id the collection APIs use
  Kind       string    `json:"kind"`    // thread | heap | tcp
  Cluster    string    `json:"cluster"` // cluster name (X-Cluster) it was started on
  Owner      string    `json:"owner"`   // OpenShift username that started it
  Namespace  string    `json:"namespace"`
  Deployment string    `json:"deployment,omitempty"`
  Pod        string    `json:"pod"`
  Container  string    `json:"container,omitempty"`
  IsRouter   bool      `json:"is_router,omitempty"`
  Status     string    `json:"status"`               // raw backend status (queued, in_progress, complete, error, ...)
  Extraction string    `json:"extraction,omitempty"` // TCP only: pending | extracting | extracted | failed
  Error      string    `json:"error,omitempty"`
  Warning    string    `json:"warning,omitempty"`
  StartedAt  time.Time `json:"started_at"`
  FinishedAt time.Time `json:"finished_at"`
  FileName   string    `json:"file_name,omitempty"`
  FilePath   string    `json:"file_path,omitempty"` // server-side location; never sent to the browser
  SizeBytes  int64     `json:"size_bytes,omitempty"`
  UpdatedAt  time.Time `json:"updated_at"`
}

// View is the JSON shape returned to the browser (no server paths).
type View struct {
  JobID        string `json:"job_id"`
  Type         string `json:"type"`
  Cluster      string `json:"cluster"`
  Namespace    string `json:"namespace"`
  Deployment   string `json:"deployment,omitempty"`
  Pod          string `json:"pod"`
  Container    string `json:"container,omitempty"`
  IsRouter     bool   `json:"is_router,omitempty"`
  RequestedBy  string `json:"requested_by"`
  Status       string `json:"status"`       // raw status
  StatusGroup  string `json:"status_group"` // pending | running | completed | failed | cancelled
  Extraction   string `json:"extraction_status,omitempty"`
  StartedAt    string `json:"started_at"`
  FinishedAt   string `json:"finished_at,omitempty"`
  DurationSec  int64  `json:"duration_seconds"`
  FileName     string `json:"file_name,omitempty"`
  SizeBytes    int64  `json:"size_bytes,omitempty"`
  Downloadable bool   `json:"downloadable"`
  FileExpired  bool   `json:"file_expired,omitempty"`
  Error        string `json:"error,omitempty"`
  Warning      string `json:"warning,omitempty"`
}

// Query selects and orders records. Cluster and Owner are mandatory: nothing is returned without them.
type Query struct {
  Cluster  string
  Owner    string
  Search   string // case-insensitive substring of job id, namespace, deployment, pod or container
  Kind     string // "", thread, heap, tcp
  Group    string // "", pending, running, completed, failed, cancelled
  Sort     string // started_at (default), job_id, type, status, namespace, pod, container, requested_by, duration, size, cluster
  Dir      string // asc | desc (default desc)
  Page     int    // 1-based
  PageSize int    // default 10, at most 100
}

// Page is one page of results.
type Page struct {
  Items    []View `json:"items"`
  Total    int    `json:"total"`
  Page     int    `json:"page"`
  PageSize int    `json:"page_size"`
  Pages    int    `json:"pages"`
}


