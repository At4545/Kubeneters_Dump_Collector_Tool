package handlers

import (
  "encoding/json"
  "log"
  "net/http"
  "os"
  "strings"
  "time"

  "github.com/go-chi/chi/v5"
  "github.com/openshift-tcpdump/openshift-tcpdump/internal/capture"
  "github.com/openshift-tcpdump/openshift-tcpdump/internal/config"
  "github.com/openshift-tcpdump/openshift-tcpdump/internal/middleware"
)

// startCaptureRequest is the JSON body for POST /api/captures/start.
type startCaptureRequest struct {
  Namespace  string `json:"namespace"`
  Deployment string `json:"deployment"`
  Pods       []struct {
    Name     string `json:"name"`
    NodeName string `json:"node_name"`
    PodIP    string `json:"pod_ip"`
  } `json:"pods"`
  RouterPods []struct {
    Name     string `json:"name"`
    NodeName string `json:"node_name"`
    PodIP    string `json:"pod_ip"`
  } `json:"router_pods"`
  Config struct {
    Duration     int    `json:"duration"`
    FileSize     int    `json:"file_size"`
    Rotation     int    `json:"rotation"`
    Filter       string `json:"filter"`
    Snaplen      int    `json:"snaplen"`
    RouterFilter string `json:"router_filter"`
  } `json:"config"`
}

// retryCaptureRequest is the JSON body for POST /api/captures/{captureID}/retry.
type retryCaptureRequest struct {
  PodName   string `json:"pod_name"`
  Namespace string `json:"namespace"`
}

// startCaptureResponse is the JSON response for POST /api/captures/start.
type startCaptureResponse struct {
  CaptureID string           `json:"capture_id"`
  Pods      []podStartResult `json:"pods"`
}

type podStartResult struct {
  TargetPod  string `json:"target_pod"`
  CapturePod string `json:"capture_pod"`
  Status     string `json:"status"`
  Error      string `json:"error,omitempty"`
}

// captureStatusResponse is the JSON response for GET /api/captures/{captureID}/status.
type captureStatusResponse struct {
  CaptureID string                `json:"capture_id"`
  Status    string                `json:"status"`
  Config    capture.CaptureConfig `json:"config"`
  StartedAt string                `json:"started_at"`
  Pods      []podStatusResult     `json:"pods"`
}

type podStatusResult struct {
  TargetPod        string `json:"target_pod"`
  CapturePod       string `json:"capture_pod"`
  Status           string `json:"status"`
  Error            string `json:"error,omitempty"`
  StartedAt        string `json:"started_at"`
  ElapsedSeconds   int    `json:"elapsed_seconds"`
  ExtractionStatus string `json:"extraction_status,omitempty"`
  Downloadable     bool   `json:"downloadable"`
  PVCPath          string `json:"pvc_path,omitempty"`
  IsRouterPod      bool   `json:"is_router_pod,omitempty"`
  TargetPodIP      string `json:"target_pod_ip,omitempty"`
}

// stopCaptureResponse is the JSON response for POST /api/captures/{captureID}/stop.
type stopCaptureResponse struct {
  CaptureID string          `json:"capture_id"`
  Status    string          `json:"status"`
  Pods      []podStopResult `json:"pods"`
}

type podStopResult struct {
  TargetPod string `json:"target_pod"`
  Status    string `json:"status"`
}

// retryCaptureResponse is the JSON response for POST /api/captures/{captureID}/retry.
type retryCaptureResponse struct {
  CaptureID  string `json:"capture_id"`
  TargetPod  string `json:"target_pod"`
  CapturePod string `json:"capture_pod"`
  Status     string `json:"status"`
}

// resolveBackendAuth determines the API URL and token for backend-side K8s operations.
// In-cluster: uses SA token and kubernetes.default.svc. Local dev: falls back to user token.
func resolveBackendAuth(authCtx *middleware.AuthContext) (apiURL, token string, inCluster bool) {
  saToken, err := capture.ReadSAToken()
  if err != nil {
    log.Printf("WARNING: error reading SA token: %v, falling back to user token", err)
    return authCtx.ClusterURL, authCtx.Token, false
  }
  if saToken == "" {
    log.Printf("WARNING: SA token not found (local dev mode), using user token for capture operations")
    return authCtx.ClusterURL, authCtx.Token, false
  }
  return capture.InClusterAPIURL, saToken, true
}

// resolveBackendClusterURL returns the external API URL of the cluster where the backend is deployed.
// It reads BACKEND_CLUSTER_NAME env var and resolves it via the clusters config.
// Returns empty string if not configured (disables cluster validation).
func resolveBackendClusterURL() string {
  clusterName := os.Getenv("BACKEND_CLUSTER_NAME")
  if clusterName == "" {
    return ""
  }

  clustersPath := os.Getenv("CLUSTERS_CONFIG_PATH")
  if clustersPath == "" {
    clustersPath = config.DefaultClustersPath
  }

  clusters, err := config.LoadClusters(clustersPath)
  if err != nil {
    log.Printf("WARNING: unable to resolve backend cluster URL: %v", err)
    return ""
  }

  for _, c := range clusters {
    if strings.EqualFold(c.Name, clusterName) {
      return c.APIURL
    }
  }

  log.Printf("WARNING: BACKEND_CLUSTER_NAME=%q not found in clusters config", clusterName)
  return ""
}

// NewStartCaptureHandler creates a handler for POST /api/captures/start.
// It resolves container IDs with the user token and creates capture pods with the SA token.
func NewStartCaptureHandler(mgr *capture.CaptureManager, captureImage string) http.HandlerFunc {
  return func(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    authCtx := middleware.GetAuthContext(r.Context())
    if authCtx == nil {
      w.WriteHeader(http.StatusInternalServerError)
      json.NewEncoder(w).Encode(map[string]string{"error": "missing auth context"})
      return
    }

    var req startCaptureRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
      w.WriteHeader(http.StatusBadRequest)
      json.NewEncoder(w).Encode(map[string]string{"error": "invalid request body: " + err.Error()})
      return
    }

    // Validate required fields.
    if req.Namespace == "" || req.Deployment == "" {
      w.WriteHeader(http.StatusBadRequest)
      json.NewEncoder(w).Encode(map[string]string{"error": "namespace and deployment are required"})
      return
    }
    if len(req.Pods) == 0 {
      w.WriteHeader(http.StatusBadRequest)
      json.NewEncoder(w).Encode(map[string]string{"error": "at least one pod must be selected"})
      return
    }

    // Resolve backend auth (SA token or user token fallback).
    backendAPI, backendToken, inCluster := resolveBackendAuth(authCtx)

    // Cluster validation: reject if user cluster differs from backend cluster (in-cluster only).
    if inCluster {
      backendClusterURL := resolveBackendClusterURL()
      if backendClusterURL != "" && authCtx.ClusterURL != backendClusterURL {
        w.WriteHeader(http.StatusBadRequest)
        json.NewEncoder(w).Encode(map[string]string{
          "error": "Capture is only supported on the cluster where the backend is deployed. Selected: " + authCtx.ClusterURL + ", Backend: " + backendClusterURL,
        })
        return
      }
    }

    // Apply default config for zero/empty values.
    defaults := capture.DefaultConfig()
    cfg := capture.CaptureConfig{
      Duration:  req.Config.Duration,
      FileSize:  req.Config.FileSize,
      Rotation:  req.Config.Rotation,
      Filter:    req.Config.Filter,
      Snaplen:   req.Config.Snaplen,
      Interface: defaults.Interface,
    }
    if cfg.Duration <= 0 {
      cfg.Duration = defaults.Duration
    }
    if cfg.FileSize <= 0 {
      cfg.FileSize = defaults.FileSize
    }
    if cfg.Rotation <= 0 {
      cfg.Rotation = defaults.Rotation
    }
    cfg.RouterFilter = req.Config.RouterFilter

    captureID := capture.GenerateCaptureID()
    backendNS := capture.ReadNamespace()

    session := &capture.CaptureSession{
      ID:         captureID,
      Namespace:  req.Namespace,
      Deployment: req.Deployment,
      ClusterURL: authCtx.ClusterURL,
      Pods:       make(map[string]*capture.PodCapture),
      Config:     cfg,
      StartedAt:  time.Now(),
      Status:     capture.StatusInProgress,
    }

    // Add session to manager BEFORE pod creation loop so concurrent stop can find it.
    mgr.AddSession(session)

    var results []podStartResult

    for _, pod := range req.Pods {
      // Check if session is being stopped (race condition guard).
      sess, ok := mgr.GetSession(captureID)
      if !ok || sess.Status == capture.StatusStopping {
        results = append(results, podStartResult{
          TargetPod: pod.Name,
          Status:    capture.StatusStopped,
          Error:     "session stopped during creation",
        })
        continue
      }
 
 
      // Resolve container ID and node name using USER token.
      containerInfo, err := capture.ResolveContainerInfo(authCtx.ClusterURL, authCtx.Token, req.Namespace, pod.Name)
      if err != nil {
        log.Printf("ERROR: resolving container info for %s/%s: %v", req.Namespace, pod.Name, err)
        capturePodName := capture.GenerateCapturePodName(pod.Name)
        podCapture := &capture.PodCapture{
          TargetPod:        pod.Name,
          TargetNamespace:  req.Namespace,
          CapturePodName:   capturePodName,
          TargetDeployment: req.Deployment,
          IsRouterPod:      false,
          Filter:           cfg.Filter,
          TargetPodIP:      pod.PodIP,
          Status:           capture.StatusError,
          Error:            "failed to resolve container info: " + err.Error(),
          StartedAt:        time.Now(),
          Duration:         cfg.Duration,
        }
        mgr.AddPodToSession(captureID, podCapture)
        results = append(results, podStartResult{
          TargetPod:  pod.Name,
          CapturePod: capturePodName,
          Status:     capture.StatusError,
          Error:      podCapture.Error,
        })
        continue
      }

      capturePodName := capture.GenerateCapturePodName(pod.Name)
      podCapture := &capture.PodCapture{
        TargetPod:        pod.Name,
        TargetNamespace:  req.Namespace,
        CapturePodName:   capturePodName,
        NodeName:         containerInfo.NodeName,
        ContainerID:      containerInfo.ContainerID,
        TargetDeployment: req.Deployment,
        IsRouterPod:      false,
        Filter:           cfg.Filter,
        TargetPodIP:      pod.PodIP,
        Status:           capture.StatusNotStarted,
        StartedAt:        time.Now(),
        Duration:         cfg.Duration,
      }

      if err := mgr.AddPodToSession(captureID, podCapture); err != nil {
        results = append(results, podStartResult{
          TargetPod:  pod.Name,
          CapturePod: capturePodName,
          Status:     capture.StatusError,
          Error:      "session unavailable: " + err.Error(),
        })
        continue
      }

      // Create capture pod using SA token (or user token fallback).
      if err := capture.CreateCapturePod(backendAPI, backendToken, backendNS, podCapture, cfg, captureImage, captureID); err != nil {
        log.Printf("ERROR: creating capture pod for %s: %v", pod.Name, err)
        mgr.UpdatePodStatus(captureID, pod.Name, capture.StatusError, "failed to create capture pod: "+err.Error())
        results = append(results, podStartResult{
          TargetPod:  pod.Name,
          CapturePod: capturePodName,
          Status:     capture.StatusError,
          Error:      "failed to create capture pod: " + err.Error(),
        })
        continue
      }

      mgr.UpdatePodStatus(captureID, pod.Name, capture.StatusInProgress, "")
      results = append(results, podStartResult{
        TargetPod:  pod.Name,
        CapturePod: capturePodName,
        Status:     capture.StatusInProgress,
      })
    }

    // Router pods loop: create capture pods for router pods in openshift-ingress namespace.
    for _, routerPod := range req.RouterPods {
      // Check if session is being stopped (race condition guard).
      sess, ok := mgr.GetSession(captureID)
      if !ok || sess.Status == capture.StatusStopping {
        results = append(results, podStartResult{
          TargetPod: routerPod.Name,
          Status:    capture.StatusStopped,
          Error:     "session stopped during creation",
        })
        continue
      }

      // Resolve container ID using USER token against openshift-ingress namespace.
      containerInfo, err := capture.ResolveContainerInfo(authCtx.ClusterURL, authCtx.Token, "openshift-ingress", routerPod.Name)
      if err != nil {
        log.Printf("ERROR: resolving container info for router pod %s: %v", routerPod.Name, err)
        capturePodName := capture.GenerateCapturePodName(routerPod.Name)
        podCapture := &capture.PodCapture{
          TargetPod:        routerPod.Name,
          TargetNamespace:  "openshift-ingress",
          CapturePodName:   capturePodName,
          TargetDeployment: "router-default",
          IsRouterPod:      true,
          Filter:           cfg.RouterFilter,
          TargetPodIP:      routerPod.PodIP,
          Status:           capture.StatusError,
          Error:            "failed to resolve container info: " + err.Error(),
          StartedAt:        time.Now(),
          Duration:         cfg.Duration,
        }
        mgr.AddPodToSession(captureID, podCapture)
        results = append(results, podStartResult{
          TargetPod:  routerPod.Name,
          CapturePod: capturePodName,
          Status:     capture.StatusError,
          Error:      podCapture.Error,
        })
        continue
      }

      capturePodName := capture.GenerateCapturePodName(routerPod.Name)
      podCapture := &capture.PodCapture{
        TargetPod:        routerPod.Name,
        TargetNamespace:  "openshift-ingress",
        CapturePodName:   capturePodName,
        NodeName:         containerInfo.NodeName,
        ContainerID:      containerInfo.ContainerID,
        TargetDeployment: "router-default",
        IsRouterPod:      true,
        Filter:           cfg.RouterFilter,
        TargetPodIP:      routerPod.PodIP,
        Status:           capture.StatusNotStarted,
        StartedAt:        time.Now(),
        Duration:         cfg.Duration,
      }

      if err := mgr.AddPodToSession(captureID, podCapture); err != nil {
        results = append(results, podStartResult{
          TargetPod:  routerPod.Name,
          CapturePod: capturePodName,
          Status:     capture.StatusError,
          Error:      "session unavailable: " + err.Error(),
        })
        continue
      }

      // Create capture pod using SA token (backend namespace).
      if err := capture.CreateCapturePod(backendAPI, backendToken, backendNS, podCapture, cfg, captureImage, captureID); err != nil {
        log.Printf("ERROR: creating capture pod for router %s: %v", routerPod.Name, err)
        mgr.UpdatePodStatus(captureID, routerPod.Name, capture.StatusError, "failed to create capture pod: "+err.Error())
        results = append(results, podStartResult{
          TargetPod:  routerPod.Name,
          CapturePod: capturePodName,
          Status:     capture.StatusError,
          Error:      "failed to create capture pod: " + err.Error(),
        })
        continue
      }

      mgr.UpdatePodStatus(captureID, routerPod.Name, capture.StatusInProgress, "")
      results = append(results, podStartResult{
        TargetPod:  routerPod.Name,
        CapturePod: capturePodName,
        Status:     capture.StatusInProgress,
      })
    }

    w.WriteHeader(http.StatusOK)
    json.NewEncoder(w).Encode(startCaptureResponse{
      CaptureID: captureID,
      Pods:      results,
    })
  }
}

// NewCaptureStatusHandler creates a handler for GET /api/captures/{captureID}/status.
// It polls K8s pod status and returns elapsed_seconds computed server-side.
func NewCaptureStatusHandler(mgr *capture.CaptureManager) http.HandlerFunc {
  return func(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    authCtx := middleware.GetAuthContext(r.Context())
    if authCtx == nil {
      w.WriteHeader(http.StatusInternalServerError)
      json.NewEncoder(w).Encode(map[string]string{"error": "missing auth context"})
      return
    }

    captureID := chi.URLParam(r, "captureID")
    session, ok := mgr.GetSession(captureID)
    if !ok {
      w.WriteHeader(http.StatusNotFound)
      json.NewEncoder(w).Encode(map[string]string{"error": "capture session not found"})
      return
    }

    backendAPI, backendToken, _ := resolveBackendAuth(authCtx)
    backendNS := capture.ReadNamespace()

    // Poll K8s status for pods, with extraction awareness.
    for _, pod := range session.Pods {
      // Skip K8s API call for pods that have been extracted or failed extraction
      // (capture pod has been deleted after extraction).
      if pod.ExtractionStatus == capture.ExtractionExtracted || pod.ExtractionStatus == capture.ExtractionFailed {
        continue
      }

      if pod.Status != capture.StatusInProgress {
        // For terminal pods without extraction status, check if extraction is ready.
        if pod.ExtractionStatus == "" && capture.IsTerminal(pod.Status) {
          ready, _ := capture.IsExtractionReady(backendAPI, backendToken, backendNS, pod.CapturePodName)
          if ready {
            mgr.SetExtractionStatus(captureID, pod.TargetPod, capture.ExtractionPending)
          }
        }
        continue
      }

      status, errMsg, err := capture.GetCapturePodStatus(backendAPI, backendToken, backendNS, pod.CapturePodName)
      if err != nil {
        log.Printf("WARNING: getting status for %s: %v", pod.CapturePodName, err)
        continue
      }

      // If the pod errored, fetch logs for detail.
      if status == capture.StatusError || status == capture.StatusTimedOut {
        logs, _ := capture.GetCapturePodLogs(backendAPI, backendToken, backendNS, pod.CapturePodName)
        if logs != "" && errMsg != "" {
          errMsg = errMsg + "\n" + logs
        } else if logs != "" {
          errMsg = logs
        }
      }

      mgr.UpdatePodStatus(captureID, pod.TargetPod, status, errMsg)

      // Check extraction readiness for pods still Running (K8s phase).
      // The capture entrypoint keeps the pod alive via 'exec sleep' after capture
      // completes so files can be extracted. The pod stays Running even though
      // capture is done. Detect this via EXTRACTION_READY in logs.
      if status == capture.StatusInProgress && pod.ExtractionStatus == "" {
        ready, _ := capture.IsExtractionReady(backendAPI, backendToken, backendNS, pod.CapturePodName)
        if ready {
          mgr.SetExtractionStatus(captureID, pod.TargetPod, capture.ExtractionPending)
          mgr.UpdatePodStatus(captureID, pod.TargetPod, capture.StatusComplete, "")
        }
      }

      // If pod just became terminal, check extraction readiness.
      if capture.IsTerminal(status) && pod.ExtractionStatus == "" {
        ready, _ := capture.IsExtractionReady(backendAPI, backendToken, backendNS, pod.CapturePodName)
        if ready {
          mgr.SetExtractionStatus(captureID, pod.TargetPod, capture.ExtractionPending)
        }
      }
    }

    // Check if all pods are terminal and update session status.
    mgr.AllPodsTerminal(captureID)

    // Re-read session after updates.
    session, _ = mgr.GetSession(captureID)

    now := time.Now()
    var pods []podStatusResult
    for _, pod := range session.Pods {
      elapsed := 0
      if !pod.StartedAt.IsZero() {
        elapsed = int(now.Sub(pod.StartedAt).Seconds())
      }
      pods = append(pods, podStatusResult{
        TargetPod:        pod.TargetPod,
        CapturePod:       pod.CapturePodName,
        Status:           pod.Status,
        Error:            pod.Error,
        StartedAt:        pod.StartedAt.Format(time.RFC3339),
        ElapsedSeconds:   elapsed,
        ExtractionStatus: pod.ExtractionStatus,
        Downloadable:     pod.IsDownloadable(),
        PVCPath:          pod.PVCPath,
        IsRouterPod:      pod.IsRouterPod,
        TargetPodIP:      pod.TargetPodIP,
      })
    }

    w.WriteHeader(http.StatusOK)
    json.NewEncoder(w).Encode(captureStatusResponse{
      CaptureID: captureID,
      Status:    session.Status,
      Config:    session.Config,
      StartedAt: session.StartedAt.Format(time.RFC3339),
      Pods:      pods,
    })
  }
}

// NewStopCaptureHandler creates a handler for POST /api/captures/{captureID}/stop.
// It sets the session to stopping status and returns immediately.
// The extraction goroutine handles stop signal + cleanup asynchronously.
func NewStopCaptureHandler(mgr *capture.CaptureManager) http.HandlerFunc {
  return func(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    authCtx := middleware.GetAuthContext(r.Context())
    if authCtx == nil {
      w.WriteHeader(http.StatusInternalServerError)
      json.NewEncoder(w).Encode(map[string]string{"error": "missing auth context"})
      return
    }

    captureID := chi.URLParam(r, "captureID")

    if !mgr.SetSessionStopping(captureID) {
      // Check if session exists at all.
      _, ok := mgr.GetSession(captureID)
      if !ok {
        w.WriteHeader(http.StatusNotFound)
        json.NewEncoder(w).Encode(map[string]string{"error": "capture session not found"})
        return
      }
      w.WriteHeader(http.StatusConflict)
      json.NewEncoder(w).Encode(map[string]string{"error": "capture session is already stopping or stopped"})
      return
    }

    session, _ := mgr.GetSession(captureID)

    var results []podStopResult
    for _, pod := range session.Pods {
      results = append(results, podStopResult{
        TargetPod: pod.TargetPod,
        Status:    capture.StatusStopping,
      })
    }

    w.WriteHeader(http.StatusOK)
    json.NewEncoder(w).Encode(stopCaptureResponse{
      CaptureID: captureID,
      Status:    capture.StatusStopping,
      Pods:      results,
    })
  }
}

// NewRetryCaptureHandler creates a handler for POST /api/captures/{captureID}/retry.
// It re-launches a failed or timed-out pod within an existing capture session.
func NewRetryCaptureHandler(mgr *capture.CaptureManager, captureImage string) http.HandlerFunc {
  return func(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")

    authCtx := middleware.GetAuthContext(r.Context())
    if authCtx == nil {
      w.WriteHeader(http.StatusInternalServerError)
      json.NewEncoder(w).Encode(map[string]string{"error": "missing auth context"})
      return
    }

    captureID := chi.URLParam(r, "captureID")
    session, ok := mgr.GetSession(captureID)
    if !ok {
      w.WriteHeader(http.StatusNotFound)
      json.NewEncoder(w).Encode(map[string]string{"error": "capture session not found"})
      return
    }

    var req retryCaptureRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
      w.WriteHeader(http.StatusBadRequest)
      json.NewEncoder(w).Encode(map[string]string{"error": "invalid request body: " + err.Error()})
      return
    }

    if req.PodName == "" {
      w.WriteHeader(http.StatusBadRequest)
      json.NewEncoder(w).Encode(map[string]string{"error": "pod_name is required"})
      return
    }

    // Find the failed pod in the session.
    failedPod, found := session.Pods[req.PodName]
    if !found {
      w.WriteHeader(http.StatusBadRequest)
      json.NewEncoder(w).Encode(map[string]string{"error": "pod not found in capture session"})
      return
    }

    if failedPod.Status != capture.StatusError && failedPod.Status != capture.StatusTimedOut {
      w.WriteHeader(http.StatusBadRequest)
      json.NewEncoder(w).Encode(map[string]string{"error": "pod is not in error or timed_out status, current status: " + failedPod.Status})
      return
    }

    // Use session namespace if retry request doesn't specify one.
    // For router pods, always use openshift-ingress.
    targetNS := req.Namespace
    if targetNS == "" {
      if failedPod.IsRouterPod {
        targetNS = "openshift-ingress"
      } else {
        targetNS = session.Namespace
      }
    }

    backendAPI, backendToken, _ := resolveBackendAuth(authCtx)
    backendNS := capture.ReadNamespace()

    // Resolve container info using user token (container IDs may have changed).
    containerInfo, err := capture.ResolveContainerInfo(authCtx.ClusterURL, authCtx.Token, targetNS, req.PodName)
    if err != nil {
      w.WriteHeader(http.StatusBadGateway)
      json.NewEncoder(w).Encode(map[string]string{"error": "failed to resolve container info: " + err.Error()})
      return
    }

    capturePodName := capture.GenerateCapturePodName(req.PodName)

    // Determine per-pod filter based on router status.
    podFilter := session.Config.Filter
    if failedPod.IsRouterPod {
      podFilter = session.Config.RouterFilter
    }

    podCapture := &capture.PodCapture{
      TargetPod:        req.PodName,
      TargetNamespace:  targetNS,
      CapturePodName:   capturePodName,
      NodeName:         containerInfo.NodeName,
      ContainerID:      containerInfo.ContainerID,
      TargetDeployment: failedPod.TargetDeployment,
      IsRouterPod:      failedPod.IsRouterPod,
      Filter:           podFilter,
      TargetPodIP:      failedPod.TargetPodIP,
      Status:           capture.StatusInProgress,
      StartedAt:        time.Now(),
      Duration:         session.Config.Duration,
    }

    // Set session back to in_progress if it was terminal.
    if capture.IsTerminal(session.Status) {
      mgr.SetSessionStatus(captureID, capture.StatusInProgress)
    }

    // Replace the old entry with the new pod capture.
    mgr.ReplacePodInSession(captureID, podCapture)

    // Create the capture pod via K8s API.
    if err := capture.CreateCapturePod(backendAPI, backendToken, backendNS, podCapture, session.Config, captureImage, captureID); err != nil {
      log.Printf("ERROR: creating retry capture pod for %s: %v", req.PodName, err)
      mgr.UpdatePodStatus(captureID, req.PodName, capture.StatusError, "retry failed: "+err.Error())
      w.WriteHeader(http.StatusBadGateway)
      json.NewEncoder(w).Encode(map[string]string{"error": "failed to create capture pod: " + err.Error()})
      return
    }

    w.WriteHeader(http.StatusOK)
    json.NewEncoder(w).Encode(retryCaptureResponse{
      CaptureID:  captureID,
      TargetPod:  req.PodName,
      CapturePod: capturePodName,
      Status:     capture.StatusInProgress,
    })
  }
}


