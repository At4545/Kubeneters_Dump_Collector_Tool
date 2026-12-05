package capture

import (
  "crypto/rand"
  "encoding/hex"
  "fmt"
  "log"
  "regexp"
  "strings"
  "sync"
  "time"
)

// nonDNSSafe matches characters that are not lowercase alphanumeric or hyphens.
var nonDNSSafe = regexp.MustCompile(`[^a-z0-9-]`)

// CaptureManager provides thread-safe management of capture sessions.
type CaptureManager struct {
  mu       sync.RWMutex
  sessions map[string]*CaptureSession
}

// NewCaptureManager creates a new CaptureManager with an empty session map.
func NewCaptureManager() *CaptureManager {
  return &CaptureManager{
    sessions: make(map[string]*CaptureSession),
  }
}

// AddSession stores a new capture session in the manager.
func (m *CaptureManager) AddSession(session *CaptureSession) {
  m.mu.Lock()
  defer m.mu.Unlock()
  m.sessions[session.ID] = session
}

// GetSession retrieves a capture session by ID.
// Returns the session and true if found, nil and false otherwise.
func (m *CaptureManager) GetSession(id string) (*CaptureSession, bool) {
  m.mu.RLock()
  defer m.mu.RUnlock()
  s, ok := m.sessions[id]
  return s, ok
}

// UpdatePodStatus updates the status and error message for a specific pod within a session.
func (m *CaptureManager) UpdatePodStatus(sessionID, targetPod, status, errMsg string) {
  m.mu.Lock()
  defer m.mu.Unlock()
  session, ok := m.sessions[sessionID]
  if !ok {
    return
  }
  pod, ok := session.Pods[targetPod]
  if !ok {
    return
  }
  pod.Status = status
  pod.Error = errMsg
}

// SetSessionStopping sets a session's status to StatusStopping.
// Returns true if the session was active (not already terminal/stopping), false otherwise.
func (m *CaptureManager) SetSessionStopping(sessionID string) bool {
  m.mu.Lock()
  defer m.mu.Unlock()
  session, ok := m.sessions[sessionID]
  if !ok {
    return false
  }
  if IsTerminal(session.Status) || session.Status == StatusStopping {
    return false
  }
  session.Status = StatusStopping
  return true
}

// ListActiveSessions returns all sessions that are not in a terminal state.
func (m *CaptureManager) ListActiveSessions() []*CaptureSession {
  m.mu.RLock()
  defer m.mu.RUnlock()
  var active []*CaptureSession
  for _, s := range m.sessions {
    if !IsTerminal(s.Status) {
      active = append(active, s)
    }
  }
  return active
}

// IsTerminal returns true if the given status represents a final state.
func IsTerminal(status string) bool {
  switch status {
  case StatusComplete, StatusError, StatusTimedOut, StatusStopped:
    return true
  default:
    return false
  }
}

// AllPodsTerminal checks if all pods in a session have terminal status.
// If all pods are terminal, the session status is updated to reflect the aggregate state.
// Returns true if all pods are terminal.
func (m *CaptureManager) AllPodsTerminal(sessionID string) bool {
  m.mu.Lock()
  defer m.mu.Unlock()
  session, ok := m.sessions[sessionID]
  if !ok {
    return false
  }
  if len(session.Pods) == 0 {
    return false
  }
  allTerminal := true
  hasError := false
  hasTimedOut := false
  hasStopped := false
  for _, pod := range session.Pods {
    if !IsTerminal(pod.Status) {
      allTerminal = false
      break
    }
    switch pod.Status {
    case StatusError:
      hasError = true
    case StatusTimedOut:
      hasTimedOut = true
    case StatusStopped:
      hasStopped = true
    }
  }
  if allTerminal {
    // Set session status based on pod statuses (priority: error > timed_out > stopped > complete).
    switch {
    case hasError:
      session.Status = StatusError
    case hasTimedOut:
      session.Status = StatusTimedOut
    case hasStopped:
      session.Status = StatusStopped
    default:
      session.Status = StatusComplete
    }
  }
  return allTerminal
}

// AddPodToSession adds a new PodCapture to an existing session's Pods map.
// Returns an error if the session is not found or is in a terminal/stopping state.
func (m *CaptureManager) AddPodToSession(sessionID string, pod *PodCapture) error {
  m.mu.Lock()
  defer m.mu.Unlock()
  session, ok := m.sessions[sessionID]
  if !ok {
    return fmt.Errorf("session %s not found", sessionID)
  }
  if IsTerminal(session.Status) || session.Status == StatusStopping {
    return fmt.Errorf("session %s is in state %s, cannot add pods", sessionID, session.Status)
  }
  session.Pods[pod.TargetPod] = pod
  return nil
}

// SetSessionStatus sets the status of a capture session.
// This is used to reactivate a terminal session (e.g., on retry).
func (m *CaptureManager) SetSessionStatus(sessionID, status string) {
  m.mu.Lock()
  defer m.mu.Unlock()
  session, ok := m.sessions[sessionID]
  if !ok {
    return
  }
  session.Status = status
}

// ReplacePodInSession replaces an existing pod entry in a session.
// Unlike AddPodToSession, this does not check session status — used for retry operations.
func (m *CaptureManager) ReplacePodInSession(sessionID string, pod *PodCapture) {
  m.mu.Lock()
  defer m.mu.Unlock()
  session, ok := m.sessions[sessionID]
  if !ok {
    return
  }
  session.Pods[pod.TargetPod] = pod
}

// ExtractionTarget holds the info needed to extract files from a capture pod.
type ExtractionTarget struct {
  SessionID      string
  TargetPod      string
  CapturePodName string
  Namespace      string
  Deployment     string
  CaptureID      string
}

// SetExtractionStatus updates the extraction status for a specific pod within a session.
func (m *CaptureManager) SetExtractionStatus(sessionID, targetPod, status string) {
  m.mu.Lock()
  defer m.mu.Unlock()
  session, ok := m.sessions[sessionID]
  if !ok {
    log.Printf("WARNING: SetExtractionStatus: session %s not found", sessionID)
    return
  }
  pod, ok := session.Pods[targetPod]
  if !ok {
    log.Printf("WARNING: SetExtractionStatus: pod %s not found in session %s", targetPod, sessionID)
    return
  }
  pod.ExtractionStatus = status
}

// SetPodCompleted sets the CompletedAt timestamp for a specific pod within a session.
func (m *CaptureManager) SetPodCompleted(sessionID, targetPod string, completedAt time.Time) {
  m.mu.Lock()
  defer m.mu.Unlock()
  session, ok := m.sessions[sessionID]
  if !ok {
    log.Printf("WARNING: SetPodCompleted: session %s not found", sessionID)
    return
  }
  pod, ok := session.Pods[targetPod]
  if !ok {
    log.Printf("WARNING: SetPodCompleted: pod %s not found in session %s", targetPod, sessionID)
    return
  }
  pod.CompletedAt = completedAt
}

// GetExtractionPending returns all pods with ExtractionStatus == ExtractionPending.
func (m *CaptureManager) GetExtractionPending() []ExtractionTarget {
  m.mu.RLock()
  defer m.mu.RUnlock()
  var targets []ExtractionTarget
  for _, session := range m.sessions {
    for _, pod := range session.Pods {
      if pod.ExtractionStatus == ExtractionPending {
        targets = append(targets, ExtractionTarget{
          SessionID:      session.ID,
          TargetPod:      pod.TargetPod,
          CapturePodName: pod.CapturePodName,
          Namespace:      session.Namespace,
          Deployment:     session.Deployment,
          CaptureID:      session.ID,
        })
      }
    }
  }
  return targets
}

// RemoveSession deletes a session from the manager.
func (m *CaptureManager) RemoveSession(sessionID string) {
  m.mu.Lock()
  defer m.mu.Unlock()
  delete(m.sessions, sessionID)
}

// ListAllSessions returns a slice of all sessions (for cleanup and persistence).
func (m *CaptureManager) ListAllSessions() []*CaptureSession {
  m.mu.RLock()
  defer m.mu.RUnlock()
  result := make([]*CaptureSession, 0, len(m.sessions))
  for _, s := range m.sessions {
    result = append(result, s)
  }
  return result
}

// SetPodPVCPath sets the PVC path for a specific pod within a session.
func (m *CaptureManager) SetPodPVCPath(sessionID, targetPod, pvcPath string) {
  m.mu.Lock()
  defer m.mu.Unlock()
  session, ok := m.sessions[sessionID]
  if !ok {
    log.Printf("WARNING: SetPodPVCPath: session %s not found", sessionID)
    return
  }
  pod, ok := session.Pods[targetPod]
  if !ok {
    log.Printf("WARNING: SetPodPVCPath: pod %s not found in session %s", targetPod, sessionID)
    return
  }
  pod.PVCPath = pvcPath
}

// GenerateCapturePodName creates a DNS-safe pod name for a capture pod.
// Format: tcpdump-{sanitized-target}-{8-char-hex}
// The total length is guaranteed to be at most 63 characters.
func GenerateCapturePodName(targetPod string) string {
  // Lowercase and replace non-DNS characters with hyphens.
  safe := strings.ToLower(targetPod)
  safe = nonDNSSafe.ReplaceAllString(safe, "-")
  // Collapse consecutive hyphens.
  for strings.Contains(safe, "--") {
    safe = strings.ReplaceAll(safe, "--", "-")
  }
  // Trim leading and trailing hyphens.
  safe = strings.Trim(safe, "-")
  // Truncate to 46 chars to leave room for "tcpdump-" (8) + "-" (1) + hex (8) = 17 prefix/suffix chars.
  if len(safe) > 46 {
    safe = safe[:46]
  }
  // Remove trailing hyphen after truncation.
  safe = strings.TrimRight(safe, "-")

  suffix := randomHex(8)
  if safe == "" {
    return "tcpdump-" + suffix
  }
  return "tcpdump-" + safe + "-" + suffix
}



// GenerateCaptureID generates a 16-character random hex string for use as a capture session ID.
func GenerateCaptureID() string {
  return randomHex(16)
}

// randomHex generates a random hex string of the specified length.
func randomHex(length int) string {
  b := make([]byte, (length+1)/2)
  _, err := rand.Read(b)
  if err != nil {
    // Fallback: this should never happen with crypto/rand.
    panic("crypto/rand failed: " + err.Error())
  }
  return hex.EncodeToString(b)[:length]
}


