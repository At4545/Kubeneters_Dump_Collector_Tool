package main

import (
  "context"
  "fmt"
  "io/fs"
  "log"
  "net/http"
  "os"
  "os/signal"
  "path/filepath"
  "syscall"
  "time"

  "github.com/go-chi/chi/v5"
  "github.com/go-chi/chi/v5/middleware"
  "github.com/openshift-tcpdump/openshift-tcpdump/internal/capture"
  "github.com/openshift-tcpdump/openshift-tcpdump/internal/config"
  "github.com/openshift-tcpdump/openshift-tcpdump/internal/diag"
  "github.com/openshift-tcpdump/openshift-tcpdump/internal/handlers"
  "github.com/openshift-tcpdump/openshift-tcpdump/internal/heapdump"
  "github.com/openshift-tcpdump/openshift-tcpdump/internal/history"
  authmw "github.com/openshift-tcpdump/openshift-tcpdump/internal/middleware"
  "github.com/openshift-tcpdump/openshift-tcpdump/web"
)

func main() {
  ctx, cancel := context.WithCancel(context.Background())
  defer cancel()

  // Graceful shutdown on SIGTERM/SIGINT.
  go func() {
    sigCh := make(chan os.Signal, 1)
    signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
    <-sigCh
    log.Println("Shutdown signal received, stopping background goroutines...")
    cancel()
  }()

  r := chi.NewRouter()

  // Middleware stack
  r.Use(middleware.RequestID)
  r.Use(middleware.RealIP)
  r.Use(middleware.Logger)
  r.Use(middleware.Recoverer)
  r.Use(middleware.Timeout(60 * time.Second))

  // Health routes (before any auth middleware)
  r.Get("/healthz", handlers.HealthzHandler)
  r.Get("/readyz", handlers.ReadyzHandler)

  // Cluster resolver setup
  clustersPath := os.Getenv("CLUSTERS_CONFIG_PATH")
  if clustersPath == "" {
    clustersPath = config.DefaultClustersPath
  }

  var clusterResolver config.ClusterResolver
  resolver, err := config.NewClusterResolver(clustersPath)
  if err != nil {
    log.Printf("WARNING: unable to load clusters config from %s: %v (server starting without cluster resolution)", clustersPath, err)
    // Fallback resolver: always returns false
    clusterResolver = func(name string) (string, bool) { return "", false }
  } else {
    clusterResolver = resolver
  }

  // Capture manager initialization
  captureMgr := capture.NewCaptureManager()

  // Capture image configuration
  captureImage := os.Getenv("CAPTURE_IMAGE")
  if captureImage == "" {
    captureImage = "image-registry.openshift-image-registry.svc:5000/openshift-tcpdump/capture:latest"
    log.Printf("WARNING: CAPTURE_IMAGE not set, using default: %s", captureImage)
  }

  // Thread dump manager (execs into pods; uses the ServiceAccount in-cluster, the user's token locally)
  diagMgr := diag.NewManager(diag.ConfigFromEnv())
  go diag.StartCleanupLoop(ctx, diagMgr)
  log.Println("Thread dump manager started")

  // Heap dump manager (execs into pods; uses the ServiceAccount in-cluster, the user's token locally)
  heapDumpMgr := heapdump.NewManager(heapdump.ConfigFromEnv())
  go heapdump.StartCleanupLoop(ctx, heapDumpMgr)
  log.Println("Heap dump manager started")

  // Reconcile existing capture pods on startup (in-cluster only)
  var backendNS string
  saToken, err := capture.ReadSAToken()
  if err != nil {
    log.Printf("WARNING: error reading SA token for reconciliation: %v", err)
  } else if saToken != "" {
    backendNS = capture.ReadNamespace()
    managedPods, err := capture.ListManagedPods(capture.InClusterAPIURL, saToken, backendNS)
    if err != nil {
      log.Printf("WARNING: capture pod reconciliation failed: %v", err)
    } else if len(managedPods) > 0 {
      // Group pods by capture ID and rebuild sessions.
      sessionMap := make(map[string]*capture.CaptureSession)
      for _, mp := range managedPods {
        sess, ok := sessionMap[mp.CaptureID]
        if !ok {
          sess = &capture.CaptureSession{
            ID:        mp.CaptureID,
            Namespace: mp.TargetNamespace,
            Pods:      make(map[string]*capture.PodCapture),
            StartedAt: time.Now(),
            Status:    capture.StatusInProgress,
          }
          sessionMap[mp.CaptureID] = sess
        }
        podStatus := capture.StatusInProgress
        switch mp.Phase {
        case "Succeeded":
          podStatus = capture.StatusComplete
        case "Failed":
          podStatus = capture.StatusError
        }
        sess.Pods[mp.TargetPod] = &capture.PodCapture{
          TargetPod:       mp.TargetPod,
          TargetNamespace: mp.TargetNamespace,
          CapturePodName:  mp.PodName,
          Status:          podStatus,
          StartedAt:       time.Now(),
        }
      }
      for _, sess := range sessionMap {
        captureMgr.AddSession(sess)
      }
      log.Printf("Reconciled %d capture sessions from %d existing pods", len(sessionMap), len(managedPods))
    }
  } else {
    log.Printf("Running outside cluster, skipping capture pod reconciliation")
  }

  // PVC-based reconciliation: rebuild sessions from extracted capture metadata.
  pvcBasePath := "/data/captures"
  if _, err := os.Stat(pvcBasePath); err == nil {
    filepath.Walk(pvcBasePath, func(path string, info os.FileInfo, err error) error {
      if err != nil || info.Name() != ".metadata.json" {
        return nil
      }
      meta, err := capture.ReadMetadata(path)
      if err != nil {
        log.Printf("WARNING: failed to read PVC metadata %s: %v", path, err)
        return nil
      }
      if _, exists := captureMgr.GetSession(meta.CaptureID); exists {
        return nil
      }
      sess := &capture.CaptureSession{
        ID:         meta.CaptureID,
        Namespace:  meta.TargetNamespace,
        Deployment: meta.Deployment,
        Pods:       make(map[string]*capture.PodCapture),
        Config:     meta.CaptureConfig,
        StartedAt:  meta.CompletedAt,
        Status:     capture.StatusComplete,
      }
      sess.Pods[meta.TargetPod] = &capture.PodCapture{
        TargetPod:        meta.TargetPod,
        TargetNamespace:  meta.TargetNamespace,
        Status:           capture.StatusComplete,
        ExtractionStatus: capture.ExtractionExtracted,
        CompletedAt:      meta.CompletedAt,
        PVCPath:          filepath.Dir(path),
      }
      captureMgr.AddSession(sess)
      return nil
    })
    log.Printf("PVC metadata reconciliation complete")
  }

  // Start background goroutines (in-cluster only).
  if saToken != "" {
    go capture.StartExtractionLoop(ctx, captureMgr, capture.InClusterAPIURL, backendNS)
    log.Println("Background extraction goroutine started")

    go capture.StartCleanupLoop(ctx, captureMgr, capture.InClusterAPIURL, backendNS)
    log.Println("Background cleanup goroutine started")
  }

  // History: persistent per-user record of every collection (served by GET /api/history)
  historyStore := history.Start(ctx, history.OptionsFromEnv(diagMgr.BaseDir(), heapDumpMgr.BaseDir()), captureMgr)

  // API route group
  r.Route("/api", func(api chi.Router) {
    // Public routes
    api.Get("/clusters", handlers.NewListClustersHandler(clustersPath))

    // Authenticated routes
    api.Group(func(auth chi.Router) {
      auth.Use(authmw.AuthMiddleware(clusterResolver))
      auth.Post("/auth/validate", handlers.ValidateTokenHandler)
      auth.Get("/namespaces", handlers.ListNamespacesHandler)
      auth.Get("/namespaces/{namespace}/deployments", handlers.ListDeploymentsHandler)
      auth.Get("/namespaces/{namespace}/deployments/{deployment}/pods", handlers.ListPodsHandler)

      // Capture lifecycle routes
      auth.Post("/captures/start", handlers.NewRecordingCaptureStart(handlers.NewStartCaptureHandler(captureMgr, captureImage), historyStore))
      auth.Get("/captures/{captureID}/status", handlers.NewCaptureStatusHandler(captureMgr))
      auth.Post("/captures/{captureID}/stop", handlers.NewStopCaptureHandler(captureMgr))
      auth.Post("/captures/{captureID}/retry", handlers.NewRetryCaptureHandler(captureMgr, captureImage))
      auth.Get("/captures/{captureID}/pods/{targetPod}/download", handlers.NewDownloadHandler(captureMgr))

      // Heap dump routes
      auth.Post("/heapdump/start", handlers.NewHeapDumpStartHandler(heapDumpMgr))
      auth.Get("/heapdump/status", handlers.NewHeapDumpStatusHandler(heapDumpMgr))
      auth.Post("/heapdump/{jobID}/cancel", handlers.NewHeapDumpCancelHandler(heapDumpMgr))
      auth.Post("/heapdump/{jobID}/ticket", handlers.NewHeapDumpTicketHandler(heapDumpMgr))

      // History routes
      auth.Get("/history", handlers.NewHistoryListHandler(historyStore))
      auth.Post("/history/{jobID}/ticket", handlers.NewHistoryTicketHandler(historyStore))

      // Thread dump routes
      auth.Get("/namespaces/{namespace}/pods/{pod}/containers", handlers.NewDiagContainersHandler())
      auth.Post("/diagnostics/start", handlers.NewDiagStartHandler(diagMgr))
      auth.Get("/diagnostics/status", handlers.NewDiagStatusHandler(diagMgr))
      auth.Post("/diagnostics/{jobID}/cancel", handlers.NewDiagCancelHandler(diagMgr))
      auth.Post("/diagnostics/{jobID}/ticket", handlers.NewDiagTicketHandler(diagMgr))
    })
  })

  // Thread dump dohwnload: te one-time ticket in the URL is the credential (a plain link cannot send a Bearer header)
  r.Get("/download/diag/{ticket}", handlers.NewDiagDownloadHandler(diagMgr))

  // Heap dump download: the one-time ticket in the URL is the credential (a plain link cannot send a Bearer header)
  r.Get("/download/heapdump/{ticket}", handlers.NewHeapDumpDownloadHandler(heapDumpMgr))
  // History download: the one-time ticket in the URL is the credential (a plain link cannot send a Bearer header)
  r.Get("/download/history/{ticket}", handlers.NewHistoryDownloadHandler(historyStore))

  // Static file server at root (catch-all, must be last)
  staticFS, err := fs.Sub(web.StaticFiles, "static")
  if err != nil {
    log.Fatalf("Failed to create sub filesystem: %v", err)
  }
  r.Mount("/", handlers.StaticFileServer(staticFS))

  // Determine port
  port := os.Getenv("PORT")
  if port == "" {
    port = "8080"
  }

  fmt.Printf("Server starting on port %s\n", port)
  if err := http.ListenAndServe(":"+port, r); err != nil {
    log.Fatalf("Server failed: %v", err)
  }
}


