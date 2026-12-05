package capture

import "time"

// Capture status constants.
const (
  StatusNotStarted = "not_started"
  StatusInProgress = "in_progress"
  StatusComplete   = "complete"
  StatusError      = "error"
  StatusTimedOut   = "timed_out"
  StatusStopped    = "stopped"
  StatusStopping   = "stopping"
)

// Extraction status constants.
const (
  ExtractionNone       = ""
  ExtractionPending    = "pending"
  ExtractionExtracting = "extracting"
  ExtractionExtracted  = "extracted"
  ExtractionFailed     = "failed"
)

// CaptureConfig holds the tcpdump capture parameters.
type CaptureConfig struct {
  Duration     int    `json:"duration"`
  FileSize     int    `json:"file_size"`
  Rotation     int    `json:"rotation"`
  Interface    string `json:"interface"`
  Snaplen      int    `json:"snaplen"`
  Filter       string `json:"filter"`
  RouterFilter string `json:"router_filter,omitempty"`
}

// PodCapture tracks the state of a single capture pod targeting a specific pod.
type PodCapture struct {
  TargetPod        string    `json:"target_pod"`
  TargetNamespace  string    `json:"target_namespace"`
  CapturePodName   string    `json:"capture_pod"`
  NodeName         string    `json:"node_name"`
  ContainerID      string    `json:"container_id"`
  Status           string    `json:"status"`
  Error            string    `json:"error,omitempty"`
  StartedAt        time.Time `json:"started_at"`
  Duration         int       `json:"duration"`
  TargetDeployment string    `json:"target_deployment,omitempty"`
  IsRouterPod      bool      `json:"is_router_pod,omitempty"`
  TargetPodIP      string    `json:"target_pod_ip,omitempty"`
  Filter           string    `json:"filter,omitempty"`
  ExtractionStatus string    `json:"extraction_status"`
  CompletedAt      time.Time `json:"completed_at,omitempty"`
  PVCPath          string    `json:"pvc_path,omitempty"`
}

// IsDownloadable returns true if the pod's capture files have been extracted to the PVC.
func (p *PodCapture) IsDownloadable() bool {
  return p.ExtractionStatus == ExtractionExtracted
}

// CaptureSession groups all capture pods for a single capture request.
type CaptureSession struct {
  ID         string                 `json:"capture_id"`
  Namespace  string                 `json:"namespace"`
  Deployment string                 `json:"deployment,omitempty"`
  ClusterURL string                 `json:"cluster_url"`
  Pods       map[string]*PodCapture `json:"pods"`
  Config     CaptureConfig          `json:"config"`
  StartedAt  time.Time              `json:"started_at"`
  Status     string                 `json:"status"`
}

// DefaultConfig returns a CaptureConfig with sensible defaults.
// Duration=300s, FileSize=20MB, Rotation=5 files, Interface=any, Snaplen=0 (unlimited).
func DefaultConfig() CaptureConfig {
  return CaptureConfig{
    Duration:  300,
    FileSize:  20,
    Rotation:  5,
    Interface: "any",
    Snaplen:   0,
    Filter:    "",
  }
}


