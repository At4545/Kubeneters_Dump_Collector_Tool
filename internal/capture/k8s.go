package capture

import (
  "archive/tar"
  "crypto/tls"
  "encoding/json"
  "fmt"
  "io"
  "log"
  "net/http"
  "net/url"
  "os"
  "path/filepath"
  "strconv"
  "strings"
  "time"

  "github.com/gorilla/websocket"
)

const (
  // InClusterAPIURL is the default Kubernetes API URL when running inside a cluster.
  InClusterAPIURL = "https://kubernetes.default.svc"

  // saTokenPath is the filesystem path for the projected ServiceAccount token.
  saTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"

  // saNamespacePath is the filesystem path for the ServiceAccount namespace.
  saNamespacePath = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
)

// ManagedPodInfo holds metadata about a capture pod found via label selector.
type ManagedPodInfo struct {
  PodName         string `json:"pod_name"`
  CaptureID       string `json:"capture_id"`
  TargetPod       string `json:"target_pod"`
  TargetNamespace string `json:"target_namespace"`
  Phase           string `json:"phase"`
}

// newInsecureClient returns an http.Client that skips TLS verification with a 10s timeout.
// This matches the pattern in internal/k8s/client.go for OpenShift internal clusters with self-signed certs.
func newInsecureClient() *http.Client {
  return &http.Client{
    Timeout: 10 * time.Second,
    Transport: &http.Transport{
      TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // OpenShift internal clusters use self-signed certs
    },
  }
}

// ReadSAToken reads the ServiceAccount token from the filesystem.
// Returns the token string on success, or empty string and nil error if the file does not exist
// (local dev fallback handled by caller).
func ReadSAToken() (string, error) {
  data, err := os.ReadFile(saTokenPath)
  if err != nil {
    if os.IsNotExist(err) {
      return "", nil
    }
    return "", fmt.Errorf("reading SA token: %w", err)
  }
  return strings.TrimSpace(string(data)), nil
}

// ReadNamespace returns the namespace the backend is running in.
// Reads from the SA namespace file, falls back to NAMESPACE env var, then "default".
func ReadNamespace() string {
  data, err := os.ReadFile(saNamespacePath)
  if err == nil {
    ns := strings.TrimSpace(string(data))
    if ns != "" {
      return ns
    }
  }
  if ns := os.Getenv("NAMESPACE"); ns != "" {
    return ns
  }
  return "default"
}

// ContainerInfo holds the resolved container ID and node name for a target pod.
type ContainerInfo struct {
  ContainerID string
  NodeName    string
}

// ResolveContainerInfo resolves the running container ID and node name for a target pod.
// Uses the user's token to read the target pod from the cluster API.
// Returns the first running container's ID (stripped of cri-o:// prefix) and the node name.
func ResolveContainerInfo(clusterURL, token, namespace, podName string) (*ContainerInfo, error) {
  client := newInsecureClient()

  apiURL := strings.TrimRight(clusterURL, "/") +
    "/api/v1/namespaces/" + url.PathEscape(namespace) + "/pods/" + url.PathEscape(podName)

  req, err := http.NewRequest(http.MethodGet, apiURL, nil)
  if err != nil {
    return nil, fmt.Errorf("creating request: %w", err)
  }
  req.Header.Set("Authorization", "Bearer "+token)

  resp, err := client.Do(req)
  if err != nil {
    return nil, fmt.Errorf("requesting pod info: %w", err)
  }
  defer resp.Body.Close()

  body, err := io.ReadAll(resp.Body)
  if err != nil {
    return nil, fmt.Errorf("reading response: %w", err)
  }

  if resp.StatusCode != http.StatusOK {
    return nil, fmt.Errorf("get pod returned status %d: %s", resp.StatusCode, truncateBody(body))
  }

  // Parse the pod JSON to extract nodeName and containerStatuses.
  var podResp struct {
    Spec struct {
      NodeName string `json:"nodeName"`
    } `json:"spec"`
    Status struct {
      ContainerStatuses []struct {
        ContainerID string `json:"containerID"`
        State       struct {
          Running *struct{} `json:"running"`
        } `json:"state"`
      } `json:"containerStatuses"`
    } `json:"status"`
  }

  if err := json.Unmarshal(body, &podResp); err != nil {
    return nil, fmt.Errorf("parsing pod response: %w", err)
  }

  // Find the first running container.
  for _, cs := range podResp.Status.ContainerStatuses {
    if cs.State.Running != nil && cs.ContainerID != "" {
      containerID := cs.ContainerID
      // Strip runtime prefix (e.g., "cri-o://").
      if idx := strings.Index(containerID, "://"); idx != -1 {
        containerID = containerID[idx+3:]
      }
      return &ContainerInfo{
        ContainerID: containerID,
        NodeName:    podResp.Spec.NodeName,
      }, nil
    }
  }

  return nil, fmt.Errorf("no running container found in pod %s/%s", namespace, podName)
}

// CreateCapturePod creates a privileged capture pod on the target node via the K8s REST API.
// Uses the backend SA token to create the pod in the backend's namespace.
func CreateCapturePod(apiURL, token, namespace string, pod *PodCapture, config CaptureConfig, captureImage string, captureID string) error {
  client := newInsecureClient()

  podSpec := buildCapturePodSpec(namespace, pod, config, captureImage, captureID)

  podJSON, err := json.Marshal(podSpec)
  if err != nil {
    return fmt.Errorf("marshaling pod spec: %w", err)
  }

  reqURL := strings.TrimRight(apiURL, "/") +
    "/api/v1/namespaces/" + url.PathEscape(namespace) + "/pods"

  req, err := http.NewRequest(http.MethodPost, reqURL, strings.NewReader(string(podJSON)))
  if err != nil {
    return fmt.Errorf("creating request: %w", err)
  }
  req.Header.Set("Authorization", "Bearer "+token)
  req.Header.Set("Content-Type", "application/json")

  resp, err := client.Do(req)
  if err != nil {
    return fmt.Errorf("creating capture pod: %w", err)
  }
  defer resp.Body.Close()

  body, err := io.ReadAll(resp.Body)
  if err != nil {
    return fmt.Errorf("reading create response: %w", err)
  }

  if resp.StatusCode != http.StatusCreated {
    return fmt.Errorf("create pod returned status %d: %s", resp.StatusCode, truncateBody(body))
  }

  return nil
}

// buildCapturePodSpec constructs the complete pod spec as a map for JSON marshaling.
func buildCapturePodSpec(namespace string, pod *PodCapture, config CaptureConfig, captureImage string, captureID string) map[string]interface{} {
  privileged := true
  activeDeadline := int64(config.Duration + 300)
  terminationGrace := int64(15)

  return map[string]interface{}{
    "apiVersion": "v1",
    "kind":       "Pod",
    "metadata": map[string]interface{}{
      "name":      pod.CapturePodName,
      "namespace": namespace,
      "labels": map[string]string{
        "app.kubernetes.io/managed-by":       "openshift-tcpdump",
        "openshift-tcpdump/capture-id":       captureID,
        "openshift-tcpdump/target-pod":       sanitizeLabelValue(pod.TargetPod),
        "openshift-tcpdump/target-namespace": sanitizeLabelValue(pod.TargetNamespace),
      },
    },
    "spec": map[string]interface{}{
      "serviceAccountName":            "tcpdump-capture-sa",
      "hostPID":                       true,
      "nodeName":                      pod.NodeName,
      "restartPolicy":                 "Never",
      "activeDeadlineSeconds":         activeDeadline,
      "terminationGracePeriodSeconds": terminationGrace,
      "containers": []map[string]interface{}{
        {
          "name":  "capture",
          "image": captureImage,
          "securityContext": map[string]interface{}{
            "privileged": &privileged,
          },
          "resources": map[string]interface{}{
            "requests": map[string]string{
              "cpu":    "50m",
              "memory": "64Mi",
            },
            "limits": map[string]string{
              "cpu":    "200m",
              "memory": "128Mi",
            },
          },
          "env": []map[string]string{
            {"name": "TARGET_CONTAINER_ID", "value": pod.ContainerID},
            {"name": "CAPTURE_DURATION", "value": strconv.Itoa(config.Duration)},
            {"name": "CAPTURE_FILE_SIZE", "value": strconv.Itoa(config.FileSize)},
            {"name": "CAPTURE_ROTATION", "value": strconv.Itoa(config.Rotation)},
            {"name": "CAPTURE_INTERFACE", "value": config.Interface},
            {"name": "CAPTURE_SNAPLEN", "value": strconv.Itoa(config.Snaplen)},
            {"name": "CAPTURE_FILTER", "value": pod.Filter},
          },
          "volumeMounts": []map[string]string{
            {"name": "capture-storage", "mountPath": "/capture"},
          },
        },
      },
      "volumes": []map[string]interface{}{
        {
          "name": "capture-storage",
          "emptyDir": map[string]string{
            "sizeLimit": "500Mi",
          },
        },
      },
    },
  }
}



// DeleteCapturePod deletes a capture pod with a 10-second grace period.
// Accepts both 200 and 404 as success (pod may already be gone).
func DeleteCapturePod(apiURL, token, namespace, podName string) error {
  client := newInsecureClient()

  reqURL := strings.TrimRight(apiURL, "/") +
    "/api/v1/namespaces/" + url.PathEscape(namespace) + "/pods/" + url.PathEscape(podName) +
    "?gracePeriodSeconds=10"

  req, err := http.NewRequest(http.MethodDelete, reqURL, nil)
  if err != nil {
    return fmt.Errorf("creating delete request: %w", err)
  }
  req.Header.Set("Authorization", "Bearer "+token)

  resp, err := client.Do(req)
  if err != nil {
    return fmt.Errorf("deleting capture pod: %w", err)
  }
  defer resp.Body.Close()

  // Drain the body.
  body, _ := io.ReadAll(resp.Body)

  if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
    return fmt.Errorf("delete pod returned status %d: %s", resp.StatusCode, truncateBody(body))
  }

  return nil
}

// PatchActiveDeadlineSeconds patches a pod's activeDeadlineSeconds to trigger graceful termination.
// This allows tcpdump to flush files before the pod exits, preserving pcap data in emptyDir.
func PatchActiveDeadlineSeconds(apiURL, token, namespace, podName string, seconds int) error {
  client := newInsecureClient()

  patchBody := fmt.Sprintf(`{"spec":{"activeDeadlineSeconds":%d}}`, seconds)

  reqURL := strings.TrimRight(apiURL, "/") +
    "/api/v1/namespaces/" + url.PathEscape(namespace) + "/pods/" + url.PathEscape(podName)

  req, err := http.NewRequest(http.MethodPatch, reqURL, strings.NewReader(patchBody))
  if err != nil {
    return fmt.Errorf("creating patch request: %w", err)
  }
  req.Header.Set("Authorization", "Bearer "+token)
  req.Header.Set("Content-Type", "application/strategic-merge-patch+json")

  resp, err := client.Do(req)
  if err != nil {
    return fmt.Errorf("patching pod: %w", err)
  }
  defer resp.Body.Close()

  body, _ := io.ReadAll(resp.Body)

  if resp.StatusCode != http.StatusOK {
    return fmt.Errorf("patch pod returned status %d: %s", resp.StatusCode, truncateBody(body))
  }

  return nil
}

// GetCapturePodStatus reads a capture pod's status and maps it to a capture status string.
// Returns the capture status, an error message (for failed pods), and any request error.
func GetCapturePodStatus(apiURL, token, namespace, podName string) (status string, errMsg string, err error) {
  client := newInsecureClient()

  reqURL := strings.TrimRight(apiURL, "/") +
    "/api/v1/namespaces/" + url.PathEscape(namespace) + "/pods/" + url.PathEscape(podName)

  req, err := http.NewRequest(http.MethodGet, reqURL, nil)
  if err != nil {
    return "", "", fmt.Errorf("creating request: %w", err)
  }
  req.Header.Set("Authorization", "Bearer "+token)

  resp, err := client.Do(req)
  if err != nil {
    return "", "", fmt.Errorf("requesting pod status: %w", err)
  }
  defer resp.Body.Close()

  body, err := io.ReadAll(resp.Body)
  if err != nil {
    return "", "", fmt.Errorf("reading response: %w", err)
  }

  // 404 means the pod was deleted (stopped).
  if resp.StatusCode == http.StatusNotFound {
    return StatusStopped, "", nil
  }

  if resp.StatusCode != http.StatusOK {
    return "", "", fmt.Errorf("get pod returned status %d: %s", resp.StatusCode, truncateBody(body))
  }

  var podResp struct {
    Status struct {
      Phase             string `json:"phase"`
      Reason            string `json:"reason"`
      Message           string `json:"message"`
      ContainerStatuses []struct {
        State struct {
          Waiting *struct {
            Reason  string `json:"reason"`
            Message string `json:"message"`
          } `json:"waiting"`
          Terminated *struct {
            ExitCode int32  `json:"exitCode"`
            Reason   string `json:"reason"`
            Message  string `json:"message"`
          } `json:"terminated"`
        } `json:"state"`
      } `json:"containerStatuses"`
    } `json:"status"`
  }

  if err := json.Unmarshal(body, &podResp); err != nil {
    return "", "", fmt.Errorf("parsing pod status: %w", err)
  }

  phase := podResp.Status.Phase

  // Check for waiting containers first (ImagePullBackOff, CrashLoopBackOff, etc.).
  for _, cs := range podResp.Status.ContainerStatuses {
    if cs.State.Waiting != nil {
      reason := cs.State.Waiting.Reason
      if reason == "ImagePullBackOff" || reason == "ErrImagePull" || reason == "CrashLoopBackOff" || reason == "CreateContainerError" {
        msg := reason
        if cs.State.Waiting.Message != "" {
          msg = reason + ": " + cs.State.Waiting.Message
        }
        return StatusError, msg, nil
      }
    }
  }

  switch phase {
  case "Pending":
    return StatusInProgress, "", nil
  case "Running":
    return StatusInProgress, "", nil
  case "Succeeded":
    return StatusComplete, "", nil
  case "Failed":
    // Check for activeDeadlineSeconds exceeded.
    if podResp.Status.Reason == "DeadlineExceeded" {
      return StatusTimedOut, "activeDeadlineSeconds exceeded", nil
    }
    // Extract error details from container terminated state.
    for _, cs := range podResp.Status.ContainerStatuses {
      if cs.State.Terminated != nil {
        msg := cs.State.Terminated.Reason
        if cs.State.Terminated.Message != "" {
          msg = msg + ": " + cs.State.Terminated.Message
        }
        if msg == "" {
          msg = fmt.Sprintf("exit code %d", cs.State.Terminated.ExitCode)
        }
        return StatusError, msg, nil
      }
    }
    msg := podResp.Status.Message
    if msg == "" {
      msg = "pod failed"
    }
    return StatusError, msg, nil
  default:
    return StatusInProgress, "", nil
  }
}

// GetCapturePodLogs retrieves the tail of a capture pod's logs.
// Returns the log text on success, or empty string on error (logs are best-effort).
func GetCapturePodLogs(apiURL, token, namespace, podName string) (string, error) {
  client := newInsecureClient()

  reqURL := strings.TrimRight(apiURL, "/") +
    "/api/v1/namespaces/" + url.PathEscape(namespace) + "/pods/" + url.PathEscape(podName) +
    "/log?tailLines=50"

  req, err := http.NewRequest(http.MethodGet, reqURL, nil)
  if err != nil {
    return "", nil
  }
  req.Header.Set("Authorization", "Bearer "+token)

  resp, err := client.Do(req)
  if err != nil {
    return "", nil
  }
  defer resp.Body.Close()

  body, err := io.ReadAll(resp.Body)
  if err != nil {
    return "", nil
  }

  if resp.StatusCode != http.StatusOK {
    return "", nil
  }

  return string(body), nil
}

// ListManagedPods lists all capture pods managed by openshift-tcpdump via label selector.
// Returns a slice of ManagedPodInfo with metadata parsed from labels and status.
func ListManagedPods(apiURL, token, namespace string) ([]ManagedPodInfo, error) {
  client := newInsecureClient()

  selector := url.QueryEscape("app.kubernetes.io/managed-by=openshift-tcpdump")
  reqURL := strings.TrimRight(apiURL, "/") +
    "/api/v1/namespaces/" + url.PathEscape(namespace) + "/pods?labelSelector=" + selector

  req, err := http.NewRequest(http.MethodGet, reqURL, nil)
  if err != nil {
    return nil, fmt.Errorf("creating request: %w", err)
  }
  req.Header.Set("Authorization", "Bearer "+token)

  resp, err := client.Do(req)
  if err != nil {
    return nil, fmt.Errorf("listing managed pods: %w", err)
  }
  defer resp.Body.Close()

  body, err := io.ReadAll(resp.Body)
  if err != nil {
    return nil, fmt.Errorf("reading response: %w", err)
  }

  if resp.StatusCode != http.StatusOK {
    return nil, fmt.Errorf("list pods returned status %d: %s", resp.StatusCode, truncateBody(body))
  }

  var listResp struct {
    Items []struct {
      Metadata struct {
        Name   string            `json:"name"`
        Labels map[string]string `json:"labels"`
      } `json:"metadata"`
      Status struct {
        Phase string `json:"phase"`
      } `json:"status"`
    } `json:"items"`
  }

  if err := json.Unmarshal(body, &listResp); err != nil {
    return nil, fmt.Errorf("parsing pod list: %w", err)
  }

  var pods []ManagedPodInfo
  for _, item := range listResp.Items {
    pods = append(pods, ManagedPodInfo{
      PodName:         item.Metadata.Name,
      CaptureID:       item.Metadata.Labels["openshift-tcpdump/capture-id"],
      TargetPod:       item.Metadata.Labels["openshift-tcpdump/target-pod"],
      TargetNamespace: item.Metadata.Labels["openshift-tcpdump/target-namespace"],
      Phase:           item.Status.Phase,
    })
  }

  return pods, nil
}

// sanitizeLabelValue ensures a string is safe for use as a Kubernetes label value.
// Label values must be 63 chars or less, start/end with alphanumeric, and contain only
// alphanumeric, hyphens, underscores, and dots.
func sanitizeLabelValue(s string) string {
  if len(s) > 63 {
    s = s[:63]
  }
  // Replace invalid characters.
  var b strings.Builder
  for _, r := range s {
    if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
      b.WriteRune(r)
    } else {
      b.WriteRune('-')
    }
  }
  result := b.String()
  // Trim leading/trailing non-alphanumeric.
  result = strings.TrimLeftFunc(result, func(r rune) bool {
    return !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'))
  })
  result = strings.TrimRightFunc(result, func(r rune) bool {
    return !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'))
  })
  return result
}

// truncateBody truncates a response body for error messages.
func truncateBody(body []byte) string {
  const maxLen = 200
  if len(body) > maxLen {
    return string(body[:maxLen]) + "..."
  }
  return string(body)
}

// ExecInPod opens a WebSocket connection to exec a command in a capture pod.
// It returns the WebSocket connection for the caller to read from.
func ExecInPod(apiURL, token, namespace, podName string, command []string) (*websocket.Conn, error) {
  wsURL := strings.Replace(apiURL, "https://", "wss://", 1)
  wsURL = strings.Replace(wsURL, "http://", "ws://", 1)

  params := url.Values{}
  for _, c := range command {
    params.Add("command", c)
  }
  params.Set("container", "capture")
  params.Set("stdout", "true")
  params.Set("stderr", "true")

  wsURL = strings.TrimRight(wsURL, "/") +
    "/api/v1/namespaces/" + url.PathEscape(namespace) +
    "/pods/" + url.PathEscape(podName) +
    "/exec?" + params.Encode()

  dialer := websocket.Dialer{
    TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
    Subprotocols:    []string{"v4.channel.k8s.io"},
  }

  header := http.Header{}
  header.Set("Authorization", "Bearer "+token)

  conn, resp, err := dialer.Dial(wsURL, header)
  if err != nil {
    if resp != nil {
      defer resp.Body.Close()
      body, _ := io.ReadAll(resp.Body)
      return nil, fmt.Errorf("websocket exec dial: %w (HTTP %d: %s)", err, resp.StatusCode, string(body))
    }
    return nil, fmt.Errorf("websocket exec dial: %w", err)
  }
  return conn, nil
}

// ExecTarStream opens a WebSocket exec in the capture pod to stream a tar archive of /capture/.
// Returns an io.ReadCloser that yields the tar byte stream.
func ExecTarStream(apiURL, token, namespace, podName string) (io.ReadCloser, error) {
  conn, err := ExecInPod(apiURL, token, namespace, podName, []string{"tar", "cf", "-", "-C", "/capture", "."})
  if err != nil {
    return nil, fmt.Errorf("exec tar stream: %w", err)
  }

  pr, pw := io.Pipe()

  go func() {
    defer conn.Close()
    defer pw.Close()
    for {
      _, msg, readErr := conn.ReadMessage()
      if readErr != nil {
        return
      }
      if len(msg) < 2 {
        continue
      }
      // K8s SPDY/WS protocol: first byte is channel number.
      // 0=stdin, 1=stdout, 2=stderr, 3=error
      switch msg[0] {
      case 1: // stdout — tar archive data
        if _, wErr := pw.Write(msg[1:]); wErr != nil {
          return
        }
      case 2: // stderr — log for debuggability
        log.Printf("WARNING: tar exec stderr for %s: %s", podName, string(msg[1:]))
      case 3: // error/status channel
        log.Printf("DEBUG: tar exec status for %s: %s", podName, string(msg[1:]))
      }
    }
  }()

  return pr, nil
}

// ExecStopCapture writes a stop marker file inside the capture pod via WebSocket exec.
// The entrypoint monitors for /tmp/stop-capture and shuts down tcpdump gracefully.
// This is pod-specific (no hostPID cross-contamination from pkill) and keeps the pod Running.
func ExecStopCapture(apiURL, token, namespace, podName string) error {
  conn, err := ExecInPod(apiURL, token, namespace, podName, []string{"touch", "/tmp/stop-capture"})
  if err != nil {
    return fmt.Errorf("exec stop signal: %w", err)
  }
  defer conn.Close()

  // Drain messages until connection closes.
  for {
    _, _, readErr := conn.ReadMessage()
    if readErr != nil {
      break
    }
  }
  return nil
}

// IsPodContainerRunning checks if the capture pod's container is still running.
// Returns false if the pod is in a terminal phase (Succeeded, Failed) or not found.
// exec into a terminated container returns HTTP 500 "container not found".
// Retries once on transient errors to avoid false negatives.
func IsPodContainerRunning(apiURL, token, namespace, podName string) bool {
  running, _ := isPodContainerRunningWithStatus(apiURL, token, namespace, podName)
  return running
}

// isPodContainerRunningWithStatus checks pod status and returns (running, k8sStatus).
// Retries once on transient errors. Returns the K8s-derived status for logging.
func isPodContainerRunningWithStatus(apiURL, token, namespace, podName string) (bool, string) {
  for attempt := 0; attempt < 2; attempt++ {
    status, _, err := GetCapturePodStatus(apiURL, token, namespace, podName)
    if err != nil {
      log.Printf("WARNING: checking pod %s status (attempt %d): %v", podName, attempt+1, err)
      if attempt == 0 {
        time.Sleep(2 * time.Second)
        continue
      }
      return false, "error: " + err.Error()
    }
    return status == StatusInProgress, status
  }
  return false, "unreachable"
}

// IsExtractionReady checks if the capture pod has written the EXTRACTION_READY marker to its logs.
func IsExtractionReady(apiURL, token, namespace, podName string) (bool, error) {
  logs, err := GetCapturePodLogs(apiURL, token, namespace, podName)
  if err != nil {
    return false, err
  }
  return strings.Contains(logs, "EXTRACTION_READY"), nil
}

// ExtractToPVC reads a tar stream and extracts pcap files to destDir on the PVC.
// Returns the list of extracted pcap filenames.
func ExtractToPVC(tarReader io.ReadCloser, destDir string) ([]string, error) {
  if err := os.MkdirAll(destDir, 0755); err != nil {
    return nil, fmt.Errorf("creating destination dir: %w", err)
  }

  tr := tar.NewReader(tarReader)
  var pcapFiles []string

  for {
    hdr, err := tr.Next()
    if err == io.EOF {
      break
    }
    if err != nil {
      tarReader.Close()
      return nil, fmt.Errorf("reading tar entry: %w", err)
    }

    target := filepath.Join(destDir, filepath.Clean(hdr.Name))

    // Path traversal guard.
    if !strings.HasPrefix(target, destDir) {
      continue
    }

    if hdr.Typeflag == tar.TypeDir {
      if err := os.MkdirAll(target, 0755); err != nil {
        tarReader.Close()
        return nil, fmt.Errorf("creating dir %s: %w", target, err)
      }
      continue
    }

    if hdr.Typeflag == tar.TypeReg || hdr.Typeflag == 0 {
      f, err := os.Create(target)
      if err != nil {
        tarReader.Close()
        return nil, fmt.Errorf("creating file %s: %w", target, err)
      }
      if _, err := io.Copy(f, tr); err != nil {
        f.Close()
        tarReader.Close()
        return nil, fmt.Errorf("writing file %s: %w", target, err)
      }
      f.Close()

      if strings.Contains(filepath.Base(target), "capture.pcap") {
        pcapFiles = append(pcapFiles, filepath.Base(target))
      }
    }
  }

  tarReader.Close()

  if len(pcapFiles) == 0 {
    return nil, fmt.Errorf("no pcap files found in capture pod")
  }

  return pcapFiles, nil
}

// CaptureMetadata holds metadata about extracted capture files.
type CaptureMetadata struct {
  CaptureID       string        `json:"capture_id"`
  TargetPod       string        `json:"target_pod"`
  TargetNamespace string        `json:"target_namespace"`
  Deployment      string        `json:"deployment"`
  CompletedAt     time.Time     `json:"completed_at"`
  CaptureConfig   CaptureConfig `json:"capture_config"`
  Files           []string      `json:"files"`
}

// WriteMetadata writes capture metadata to a .metadata.json file in destDir.
func WriteMetadata(destDir string, meta CaptureMetadata) error {
  data, err := json.MarshalIndent(meta, "", "  ")
  if err != nil {
    return fmt.Errorf("marshaling metadata: %w", err)
  }
  path := filepath.Join(destDir, ".metadata.json")
  if err := os.WriteFile(path, data, 0644); err != nil {
    return fmt.Errorf("writing metadata: %w", err)
  }
  return nil
}

// ReadMetadata reads capture metadata from a .metadata.json file.
func ReadMetadata(metadataPath string) (*CaptureMetadata, error) {
  data, err := os.ReadFile(metadataPath)
  if err != nil {
    return nil, fmt.Errorf("reading metadata: %w", err)
  }
  var meta CaptureMetadata
  if err := json.Unmarshal(data, &meta); err != nil {
    return nil, fmt.Errorf("parsing metadata: %w", err)
  }
  return &meta, nil
}

// SanitizePath ensures a string is safe for use as a filesystem path component.
// Lowercases, replaces non-alphanumeric/non-hyphen/non-dot chars with hyphens,
// collapses consecutive hyphens, trims edges, and truncates to 63 characters.
func SanitizePath(s string) string {
  result := strings.ToLower(s)
  var b strings.Builder
  for _, r := range result {
    if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '.' {
      b.WriteRune(r)
    } else {
      b.WriteRune('-')
    }
  }
  result = b.String()
  for strings.Contains(result, "--") {
    result = strings.ReplaceAll(result, "--", "-")
  }
  result = strings.Trim(result, "-")
  if result == "" {
    return "unknown"
  }
  if len(result) > 63 {
    result = result[:63]
  }
  return result
}


