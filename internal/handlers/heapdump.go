package handlers

import (
  "encoding/json"
  "errors"
  "fmt"
  "log"
  "net/http"
  "os"
  "path/filepath"
  "strings"

  "github.com/go-chi/chi/v5"
  "github.com/openshift-tcpdump/openshift-tcpdump/internal/heapdump"
  "github.com/openshift-tcpdump/openshift-tcpdump/internal/k8s"
  "github.com/openshift-tcpdump/openshift-tcpdump/internal/middleware"
)

// Heap dump HTTP handlers. They reuse the helpers of the thread dump handlers
// (diagIdentity, resolveDiagExecAuth, precheckTarget, diagJSON, diagErr), so heap dumps follow
// exactly the same identity rule as TCP capture and thread dumps:
//   - in a cluster: the backend ServiceAccount execs, and only on the backend's own cluster;
//   - locally: the user's own token execs.
// In both cases the USER's token is used to check pods/exec permission and to look up the pod.

// maxHeapDumpPodsPerRequest keeps one request from queueing a long list of multi-GB dumps.
const maxHeapDumpPodsPerRequest = 5

// ownedHeapDumpJob returns the job only if it was started by this user on this cluster.
func ownedHeapDumpJob(m *heapdump.Manager, id, username string, ac *middleware.AuthContext) (heapdump.Job, bool) {
  j, ok := m.Get(id)
  if !ok || j.Owner != username || j.Cluster != ac.ClusterName {
    return heapdump.Job{}, false
  }
  return j, true
}

type heapDumpStartRequest struct {
  Namespace  string `json:"namespace"`
  Deployment string `json:"deployment"`
  Pods       []struct {
    Name      string `json:"name"`
    Container string `json:"container"`
  } `json:"pods"`
  Options heapdump.Options `json:"options"`
}

type heapDumpStartResult struct {
  Pod   string `json:"pod"`
  JobID string `json:"job_id,omitempty"`
  Error string `json:"error,omitempty"`
}

// NewHeapDumpStartHandler serves POST /api/heapdump/start (one job per selected pod).
func NewHeapDumpStartHandler(m *heapdump.Manager) http.HandlerFunc {
  return func(w http.ResponseWriter, r *http.Request) {
    ac, username, ok := diagIdentity(w, r)
    if !ok {
      return
    }
    r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
    var req heapDumpStartRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
      diagErr(w, http.StatusBadRequest, "invalid request body: "+err.Error())
      return
    }
    if req.Namespace == "" || len(req.Pods) == 0 {
      diagErr(w, http.StatusBadRequest, "namespace and at least one pod are required")
      return
    }
    if len(req.Pods) > maxHeapDumpPodsPerRequest {
      diagErr(w, http.StatusBadRequest, fmt.Sprintf("at most %d pods per heap dump request (they run one at a time)", maxHeapDumpPodsPerRequest))
      return
    }
    // Fail fast on option problems (risk acknowledgement, PROD confirmation, limits) before touching the cluster.
    if _, err := m.Normalize(req.Options, ac.ClusterName); err != nil {
      diagErr(w, http.StatusBadRequest, err.Error())
      return
    }
    // Which identity will exec (same rule as TCP capture); may refuse a cross-cluster request.
    ea, err := resolveDiagExecAuth(m.ExecIdentity(), ac)
    if err != nil {
      // the shared helper words its refusals for thread dumps; say "Heap dumps" here
      diagErr(w, http.StatusBadRequest, strings.Replace(err.Error(), "Thread dumps are only", "Heap dumps are only", 1))
      return
    }
    // Authorization is ALWAYS checked with the user's token, even when a ServiceAccount will exec.
    allowed, err := k8s.CheckExecPermission(ac.ClusterURL, ac.Token, req.Namespace)
    if err != nil {
      diagErr(w, http.StatusBadGateway, "could not check exec permission: "+err.Error())
      return
    }
    if !allowed {
      diagErr(w, http.StatusForbidden,
        "Your account cannot 'create' pods/exec in namespace "+req.Namespace+". Use edit/admin access to that namespace.")
      return
    }

    caller := heapdump.Caller{APIURL: ea.apiURL, Token: ea.token, ExecAs: ea.as, Cluster: ac.ClusterName, Username: username}
    results := make([]heapDumpStartResult, 0, len(req.Pods))
    for _, p := range req.Pods {
      res := heapDumpStartResult{Pod: p.Name}
      if err := precheckTarget(ac, req.Namespace, req.Deployment, p.Name, p.Container); err != nil {
        res.Error = err.Error()
        results = append(results, res)
        continue
      }
      id, err := m.Start(caller, heapdump.StartRequest{
        Namespace: req.Namespace, Deployment: req.Deployment,
        Pod: heapdump.PodRef{Name: p.Name, Container: p.Container}, Options: req.Options,
      })
      if err != nil {
        res.Error = err.Error()
      } else {
        res.JobID = id
      }
      results = append(results, res)
    }
    diagJSON(w, http.StatusOK, map[string]interface{}{"jobs": results})
  }
}

// NewHeapDumpStatusHandler serves GET /api/heapdump/status?ids=a,b,c (batch, own jobs only).
func NewHeapDumpStatusHandler(m *heapdump.Manager) http.HandlerFunc {
  return func(w http.ResponseWriter, r *http.Request) {
    ac, username, ok := diagIdentity(w, r)
    if !ok {
      return
    }
    views := []heapdump.JobView{}
    ids := strings.Split(r.URL.Query().Get("ids"), ",")
    if len(ids) > 100 {
      ids = ids[:100]
    }
    for _, id := range ids {
      if j, ok := ownedHeapDumpJob(m, strings.TrimSpace(id), username, ac); ok {
        views = append(views, heapdump.View(j))
      }
    }
    diagJSON(w, http.StatusOK, map[string]interface{}{"jobs": views})
  }
}

// NewHeapDumpCancelHandler serves POST /api/heapdump/{jobID}/cancel.
func NewHeapDumpCancelHandler(m *heapdump.Manager) http.HandlerFunc {
  return func(w http.ResponseWriter, r *http.Request) {
    ac, username, ok := diagIdentity(w, r)
    if !ok {
      return
    }
    id := chi.URLParam(r, "jobID")
    if _, ok := ownedHeapDumpJob(m, id, username, ac); !ok {
      diagErr(w, http.StatusNotFound, "job not found")
      return
    }
    if err := m.Cancel(id); err != nil {
      if errors.Is(err, heapdump.ErrNotCancelOK) {
        diagErr(w, http.StatusConflict, err.Error())
        return
      }
      diagErr(w, http.StatusNotFound, err.Error())
      return
    }
    diagJSON(w, http.StatusOK, map[string]string{"status": "cancelling"})
  }
}

// NewHeapDumpTicketHandler serves POST /api/heapdump/{jobID}/ticket and returns a one-time download
// URL. A plain browser link cannot send the Bearer header; the ticket replaces it. Heap dumps can be
// many GB, so the browser downloads them natively (streamed to disk) instead of through fetch()+Blob.
func NewHeapDumpTicketHandler(m *heapdump.Manager) http.HandlerFunc {
  return func(w http.ResponseWriter, r *http.Request) {
    ac, username, ok := diagIdentity(w, r)
    if !ok {
      return
    }
    id := chi.URLParam(r, "jobID")
    if _, ok := ownedHeapDumpJob(m, id, username, ac); !ok {
      diagErr(w, http.StatusNotFound, "job not found")
      return
    }
    tk, err := m.IssueTicket(id)
    if err != nil {
      diagErr(w, http.StatusConflict, err.Error())
      return
    }
    diagJSON(w, http.StatusOK, map[string]string{"url": "/download/heapdump/" + tk})
  }
}

// NewHeapDumpDownloadHandler serves GET /download/heapdump/{ticket}. Register it OUTSIDE the auth
// middleware group: the one-time ticket is the credential. Range requests are supported.
func NewHeapDumpDownloadHandler(m *heapdump.Manager) http.HandlerFunc {
  return func(w http.ResponseWriter, r *http.Request) {
    j, err := m.RedeemTicket(chi.URLParam(r, "ticket"))
    if err != nil {
      http.Error(w, err.Error(), http.StatusNotFound)
      return
    }
    full := filepath.Clean(filepath.Join(j.Dir, j.File))
    base := filepath.Clean(m.BaseDir()) + string(os.PathSeparator)
    if !strings.HasPrefix(full, base) {
      http.Error(w, "invalid path", http.StatusBadRequest)
      return
    }
    f, err := os.Open(full)
    if err != nil {
      http.Error(w, "file no longer available", http.StatusNotFound)
      return
    }
    defer f.Close()
    st, err := f.Stat()
    if err != nil || st.IsDir() {
      http.Error(w, "file no longer available", http.StatusNotFound)
      return
    }

    log.Printf("heapdump AUDIT: download job=%s owner=%s exec_as=%s target=%s/%s file=%s size=%d from=%s",
      j.ID, j.Owner, j.ExecAs, j.Namespace, j.Pod, j.File, st.Size(), r.RemoteAddr)

    w.Header().Set("Content-Type", "application/octet-stream")
    w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", j.File))
    w.Header().Set("Cache-Control", "no-store")
    http.ServeContent(w, r, j.File, st.ModTime(), f)
  }
}


