package handlers

import (
  "archive/zip"
  "fmt"
  "io"
  "net/http"
  "os"
  "path/filepath"
  "strings"

  "github.com/go-chi/chi/v5"
  "github.com/openshift-tcpdump/openshift-tcpdump/internal/capture"
)

// NewDownloadHandler creates a handler for GET /api/captures/{captureID}/pods/{targetPod}/download.
// It streams a zip bundle of pcap files from the PVC for a specific pod capture.
func NewDownloadHandler(mgr *capture.CaptureManager) http.HandlerFunc {
  return func(w http.ResponseWriter, r *http.Request) {
    captureID := chi.URLParam(r, "captureID")
    targetPod := chi.URLParam(r, "targetPod")

    session, ok := mgr.GetSession(captureID)
    if !ok {
      http.Error(w, "session not found", http.StatusNotFound)
      return
    }

    pod, ok := session.Pods[targetPod]
    if !ok {
      http.Error(w, "pod not found", http.StatusNotFound)
      return
    }

    if pod.ExtractionStatus != capture.ExtractionExtracted {
      http.Error(w, "files not available for download", http.StatusNotFound)
      return
    }

    pvcPath := pod.PVCPath
    if pvcPath == "" {
      pvcPath = filepath.Join("/data/captures",
        capture.SanitizePath(session.Namespace),
        capture.SanitizePath(session.Deployment),
        capture.SanitizePath(targetPod),
        captureID,
      )
    }

    // Path traversal protection.
    cleanPath := filepath.Clean(pvcPath)
    if !strings.HasPrefix(cleanPath, "/data/captures/") {
      http.Error(w, "invalid path", http.StatusBadRequest)
      return
    }

    info, err := os.Stat(cleanPath)
    if err != nil || !info.IsDir() {
      http.Error(w, "capture files not found on disk", http.StatusNotFound)
      return
    }

    entries, err := os.ReadDir(cleanPath)
    if err != nil {
      http.Error(w, "failed to read capture directory", http.StatusInternalServerError)
      return
    }

    // Collect pcap files (skip dirs and .metadata.json).
    var pcapFiles []os.DirEntry
    for _, entry := range entries {
      if entry.IsDir() {
        continue
      }
      if entry.Name() == ".metadata.json" {
        continue
      }
      pcapFiles = append(pcapFiles, entry)
    }

    if len(pcapFiles) == 0 {
      http.Error(w, "no capture files found", http.StatusNotFound)
      return
    }

    // Truncate captureID for filename.
    shortID := captureID
    if len(shortID) > 8 {
      shortID = shortID[:8]
    }

    w.Header().Set("Content-Type", "application/zip")
    w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"capture-%s-%s.zip\"", targetPod, shortID))

    zw := zip.NewWriter(w)
    defer zw.Close()

    for _, entry := range pcapFiles {
      filePath := filepath.Join(cleanPath, entry.Name())
      f, err := os.Open(filePath)
      if err != nil {
        continue
      }

      zEntry, err := zw.Create(entry.Name())
      if err != nil {
        f.Close()
        continue
      }

      io.Copy(zEntry, f)
      f.Close()
    }
  }
}


