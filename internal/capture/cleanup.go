package capture

import (
  "context"
  "log"
  "os"
  "path/filepath"
  "time"
)

// StartCleanupLoop runs a background goroutine that periodically cleans up expired capture data
// and reaps orphan capture pods.
func StartCleanupLoop(ctx context.Context, mgr *CaptureManager, apiURL, namespace string) {
  ticker := time.NewTicker(6 * time.Hour)
  defer ticker.Stop()

  log.Printf("Cleanup loop started (6-hour interval, 7-day TTL)")

  // Run initial cleanup on startup.
  cleanupExpiredCaptures(mgr, apiURL, namespace)

  for {
    select {
    case <-ctx.Done():
      log.Printf("Cleanup loop stopped")
      return
    case <-ticker.C:
      cleanupExpiredCaptures(mgr, apiURL, namespace)
    }
  }
}

// cleanupExpiredCaptures walks the PVC base path, removes directories older than 7 days,
// and reaps orphan capture pods.
func cleanupExpiredCaptures(mgr *CaptureManager, apiURL, namespace string) {
  token, err := ReadSAToken()
  if err != nil {
    log.Printf("WARNING: cleanup: reading SA token: %v", err)
    return
  }

  maxAge := 7 * 24 * time.Hour
  basePath := "/data/captures"

  if _, err := os.Stat(basePath); err != nil {
    // PVC not mounted or not accessible - skip cleanup.
    return
  }

  filepath.Walk(basePath, func(path string, info os.FileInfo, err error) error {
    if err != nil {
      return nil
    }
    if info.Name() != ".metadata.json" {
      return nil
    }

    meta, readErr := ReadMetadata(path)
    if readErr != nil {
      log.Printf("WARNING: cleanup: reading metadata %s: %v, using file modtime", path, readErr)
      // Fallback to file modification time.
      if time.Since(info.ModTime()) > maxAge {
        dir := filepath.Dir(path)
        os.RemoveAll(dir)
        log.Printf("Cleaned up expired capture directory (modtime fallback): %s", dir)
        pruneEmptyParents(dir, basePath)
      }
      return nil
    }

    if time.Since(meta.CompletedAt) > maxAge {
      dir := filepath.Dir(path)
      os.RemoveAll(dir)
      mgr.RemoveSession(meta.CaptureID)
      pruneEmptyParents(dir, basePath)
      log.Printf("Cleaned up expired capture %s (completed %s ago)", meta.CaptureID, time.Since(meta.CompletedAt).Round(time.Hour))
    }

    return nil
  })

  if token != "" {
    reapOrphanPods(mgr, apiURL, token, namespace)
  }
}

// pruneEmptyParents walks up from childDir toward basePath, removing empty directories.
func pruneEmptyParents(childDir, basePath string) {
  dir := filepath.Dir(childDir)
  for dir != basePath && dir != "." && dir != "/" {
    entries, err := os.ReadDir(dir)
    if err != nil || len(entries) > 0 {
      break
    }
    os.Remove(dir)
    dir = filepath.Dir(dir)
  }
}

// reapOrphanPods deletes managed capture pods that have no matching session and are not running.
func reapOrphanPods(mgr *CaptureManager, apiURL, token, namespace string) {
  managedPods, err := ListManagedPods(apiURL, token, namespace)
  if err != nil {
    log.Printf("WARNING: cleanup: listing managed pods: %v", err)
    return
  }

  sessions := mgr.ListAllSessions()
  sessionIDs := make(map[string]bool, len(sessions))
  for _, s := range sessions {
    sessionIDs[s.ID] = true
  }

  for _, mp := range managedPods {
    if sessionIDs[mp.CaptureID] {
      continue
    }
    if mp.Phase == "Running" {
      continue
    }
    if delErr := DeleteCapturePod(apiURL, token, namespace, mp.PodName); delErr != nil {
      log.Printf("WARNING: cleanup: deleting orphan pod %s: %v", mp.PodName, delErr)
    } else {
      log.Printf("Reaped orphan capture pod %s (capture-id=%s, phase=%s)", mp.PodName, mp.CaptureID, mp.Phase)
    }
  }
}


