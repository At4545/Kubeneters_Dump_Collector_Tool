package capture

import (
  "context"
  "log"
  "path/filepath"
  "time"
)

// extractPodFiles extracts pcap files from a capture pod's emptyDir to the backend PVC.
// Returns true if extraction succeeded. On failure, marks extraction as failed and
// optionally cleans up the dead pod.
func extractPodFiles(mgr *CaptureManager, session *CaptureSession, pod *PodCapture, apiURL, token, namespace string) bool {
  // Verify container is still running before attempting exec.
  running, status := isPodContainerRunningWithStatus(apiURL, token, namespace, pod.CapturePodName)
  if !running {
    log.Printf("ERROR: container not running for %s (session %s, k8s status=%s) — cannot extract, files lost with emptyDir", pod.CapturePodName, session.ID, status)
    mgr.SetExtractionStatus(session.ID, pod.TargetPod, ExtractionFailed)
    // Best-effort cleanup of the dead pod.
    if delErr := DeleteCapturePod(apiURL, token, namespace, pod.CapturePodName); delErr != nil {
      log.Printf("WARNING: deleting dead capture pod %s: %v", pod.CapturePodName, delErr)
    }
    return false
  }

  mgr.SetExtractionStatus(session.ID, pod.TargetPod, ExtractionExtracting)

  destDir := filepath.Join("/data/captures",
    SanitizePath(pod.TargetNamespace),
    SanitizePath(pod.TargetDeployment),
    SanitizePath(pod.TargetPod),
    session.ID,
  )

  tarReader, tarErr := ExecTarStream(apiURL, token, namespace, pod.CapturePodName)
  if tarErr != nil {
    log.Printf("ERROR: tar stream for %s (session %s): %v", pod.CapturePodName, session.ID, tarErr)
    mgr.SetExtractionStatus(session.ID, pod.TargetPod, ExtractionFailed)
    return false
  }

  files, extractErr := ExtractToPVC(tarReader, destDir)
  if extractErr != nil {
    log.Printf("ERROR: extraction for %s (session %s): %v", pod.CapturePodName, session.ID, extractErr)
    mgr.SetExtractionStatus(session.ID, pod.TargetPod, ExtractionFailed)
    return false
  }

  // Write metadata.
  meta := CaptureMetadata{
    CaptureID:       session.ID,
    TargetPod:       pod.TargetPod,
    TargetNamespace: pod.TargetNamespace,
    Deployment:      pod.TargetDeployment,
    CompletedAt:     time.Now(),
    CaptureConfig:   session.Config,
    Files:           files,
  }
  if metaErr := WriteMetadata(destDir, meta); metaErr != nil {
    log.Printf("WARNING: writing metadata for %s (session %s): %v", pod.TargetPod, session.ID, metaErr)
  }

  mgr.SetPodCompleted(session.ID, pod.TargetPod, time.Now())
  mgr.SetPodPVCPath(session.ID, pod.TargetPod, destDir)

  // Delete capture pod (best-effort).
  if delErr := DeleteCapturePod(apiURL, token, namespace, pod.CapturePodName); delErr != nil {
    log.Printf("WARNING: deleting capture pod %s after extraction: %v", pod.CapturePodName, delErr)
  }

  mgr.SetExtractionStatus(session.ID, pod.TargetPod, ExtractionExtracted)
  log.Printf("Extracted files for pod %s (session %s) to %s", pod.TargetPod, session.ID, destDir)
  return true
}

// StartExtractionLoop runs a background goroutine that detects completed capture pods,
// extracts their pcap files to the backend PVC, and deletes the pods after extraction.
func StartExtractionLoop(ctx context.Context, mgr *CaptureManager, apiURL, namespace string) {
  log.Printf("Extraction loop started (interval=15s, namespace=%s)", namespace)
  ticker := time.NewTicker(15 * time.Second)
  defer ticker.Stop()

  for {
    select {
    case <-ctx.Done():
      log.Printf("Extraction loop stopped")
      return
    case <-ticker.C:
      processExtractions(mgr, apiURL, namespace)
    }
  }
}

// processExtractions scans sessions for pods ready for extraction and processes up to 3 per tick.
func processExtractions(mgr *CaptureManager, apiURL, namespace string) {
  token, err := ReadSAToken()
  if err != nil {
    log.Printf("WARNING: extraction loop: reading SA token: %v", err)
    return
  }
  if token == "" {
    return
  }

  sessions := mgr.ListAllSessions()
  processed := 0

  for _, session := range sessions {
    for _, pod := range session.Pods {
      if processed >= 3 {
        processStoppingSessions(mgr, apiURL, token, namespace)
        return
      }

      // Skip already-processed pods.
      switch pod.ExtractionStatus {
      case ExtractionExtracting, ExtractionExtracted, ExtractionFailed:
        continue
      }

      // Skip pods not yet started.
      if pod.Status == StatusNotStarted {
        continue
      }

      // For in-progress pods, check if they're actually done (pod stays Running
      // because entrypoint does 'exec sleep' after capture completes).
      if pod.Status == StatusInProgress && pod.ExtractionStatus == "" {
        ready, readyErr := IsExtractionReady(apiURL, token, namespace, pod.CapturePodName)
        if readyErr != nil || !ready {
          continue
        }
        mgr.SetExtractionStatus(session.ID, pod.TargetPod, ExtractionPending)
        mgr.UpdatePodStatus(session.ID, pod.TargetPod, StatusComplete, "")
        log.Printf("Extraction ready for in-progress pod %s (session %s)", pod.TargetPod, session.ID)
      }

      // Phase 1: Detect readiness.
      if pod.ExtractionStatus == "" {
        ready, readyErr := IsExtractionReady(apiURL, token, namespace, pod.CapturePodName)
        if readyErr != nil || !ready {
          continue
        }
        mgr.SetExtractionStatus(session.ID, pod.TargetPod, ExtractionPending)
        log.Printf("Extraction ready for pod %s (session %s)", pod.TargetPod, session.ID)
      }

      // Phase 2: Extract.
      if pod.ExtractionStatus == ExtractionPending {
        if extractPodFiles(mgr, session, pod, apiURL, token, namespace) {
          processed++
        }
      }
    }
  }

  processStoppingSessions(mgr, apiURL, token, namespace)
}

// processStoppingSessions handles sessions in StatusStopping by signaling tcpdump to stop
// via a marker file. The entrypoint detects /tmp/stop-capture, kills tcpdump internally,
// writes EXTRACTION_READY, and enters 'exec sleep' — keeping the pod Running for extraction.
func processStoppingSessions(mgr *CaptureManager, apiURL, token, namespace string) {
  sessions := mgr.ListAllSessions()

  for _, session := range sessions {
    if session.Status != StatusStopping {
      continue
    }

    for _, pod := range session.Pods {
      if pod.Status != StatusInProgress {
        continue
      }

      stopOK := true
      if err := ExecStopCapture(apiURL, token, namespace, pod.CapturePodName); err != nil {
        log.Printf("WARNING: stop signal for %s: %v, falling back to patch activeDeadlineSeconds", pod.CapturePodName, err)
        stopOK = false
        if patchErr := PatchActiveDeadlineSeconds(apiURL, token, namespace, pod.CapturePodName, 90); patchErr != nil {
          log.Printf("WARNING: patch activeDeadlineSeconds for %s: %v", pod.CapturePodName, patchErr)
        }
      }

      mgr.UpdatePodStatus(session.ID, pod.TargetPod, StatusStopped, "")

      // If stop signal succeeded, the entrypoint will detect /tmp/stop-capture (1s poll),
      // kill tcpdump, write EXTRACTION_READY, and enter 'exec sleep'.
      // The pod stays Running and capture files are in /capture/.
      // Extract immediately rather than deferring to the next ticker.
      if stopOK {
        mgr.SetExtractionStatus(session.ID, pod.TargetPod, ExtractionPending)
        log.Printf("Stopped pod %s (session %s), extracting immediately", pod.TargetPod, session.ID)

        // Pause to let entrypoint detect stop file (1s poll) + kill tcpdump + reach 'exec sleep'.
        time.Sleep(5 * time.Second)

        extractPodFiles(mgr, session, pod, apiURL, token, namespace)
      }
    }
  }
}


