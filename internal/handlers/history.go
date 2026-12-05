package handlers

import (
  "bytes"
  "encoding/json"
  "errors"
  "fmt"
  "io"
  "log"
  "net/http"
  "net/url"
  "os"
  "strconv"
  "strings"

  "github.com/go-chi/chi/v5"
  "github.com/openshift-tcpdump/openshift-tcpdump/internal/history"
  "github.com/openshift-tcpdump/openshift-tcpdump/internal/k8s"
  "github.com/openshift-tcpdump/openshift-tcpdump/internal/middleware"
)

// History HTTP handlers. They reuse diagIdentity / diagJSON / diagErr of the thread dump handlers, so the identity is
// always re-validated with the caller's own token, and a user only ever sees the collections THEY started on the
// cluster they are connected to.

type historyResponse struct {
  history.Page
  RetentionDays int `json:"retention_days"`
}

func queryInt(r *http.Request, key string, def int) int {
  if v := strings.TrimSpace(r.URL.Query().Get(key)); v != "" {
    if n, err := strconv.Atoi(v); err == nil {
      return n
    }
  }
  return def
}

// NewHistoryListHandler serves GET /api/history?search=&type=&status=&sort=&dir=&page=&page_size=
func NewHistoryListHandler(s *history.Store) http.HandlerFunc {
  return func(w http.ResponseWriter, r *http.Request) {
    ac, username, ok := diagIdentity(w, r)
    if !ok {
      return
    }
    q := r.URL.Query()
    kind, group := strings.TrimSpace(q.Get("type")), strings.TrimSpace(q.Get("status"))
    if kind != "" && kind != history.KindThread && kind != history.KindHeap && kind != history.KindTCP {
      diagErr(w, http.StatusBadRequest, "type must be one of thread, heap, tcp")
      return
    }
    switch group {
    case "", history.GroupPending, history.GroupRunning, history.GroupCompleted, history.GroupFailed, history.GroupCancelled:
    default:
      diagErr(w, http.StatusBadRequest, "status must be one of pending, running, completed, failed, cancelled")
      return
    }
    page := s.Query(history.Query{
      Cluster: ac.ClusterName, Owner: username, Search: q.Get("search"), Kind: kind, Group: group,
      Sort: q.Get("sort"), Dir: q.Get("dir"), Page: queryInt(r, "page", 1), PageSize: queryInt(r, "page_size", 10),
    })
    diagJSON(w, http.StatusOK, historyResponse{Page: page, RetentionDays: s.RetentionDays()})
  }
}

// NewHistoryTicketHandler serves POST /api/history/{jobID}/ticket: a one-time download link for a thread or heap dump
// result, valid even after a backend restart. TCP captures are downloaded through the capture download endpoint.
func NewHistoryTicketHandler(s *history.Store) http.HandlerFunc {
  return func(w http.ResponseWriter, r *http.Request) {
    ac, username, ok := diagIdentity(w, r)
    if !ok {
      return
    }
    id := chi.URLParam(r, "jobID")
    if dec, err := url.PathUnescape(id); err == nil {
      id = dec // TCP record keys contain "|", which a router may hand over percent-encoded
    }
    tk, err := s.IssueTicket(ac.ClusterName, username, id)
    switch {
    case err == nil:
      diagJSON(w, http.StatusOK, map[string]string{"url": "/download/history/" + tk})
    case errors.Is(err, history.ErrNotFound):
      diagErr(w, http.StatusNotFound, "job not found")
    case errors.Is(err, history.ErrNotAllowed):
      diagErr(w, http.StatusBadRequest, "TCP captures are downloaded through the capture download endpoint")
    default:
      diagErr(w, http.StatusConflict, "The result file is no longer available (it was removed when its retention period ended).")
    }
  }
}

// NewHistoryDownloadHandler serves GET /download/history/{ticket}. Register it OUTSIDE the auth middleware group:
// the one-time ticket is the credential (a plain browser link cannot send a Bearer header). Range requests work.
func NewHistoryDownloadHandler(s *history.Store) http.HandlerFunc {
  return func(w http.ResponseWriter, r *http.Request) {
    d, err := s.RedeemTicket(chi.URLParam(r, "ticket"))
    if err != nil {
      http.Error(w, err.Error(), http.StatusNotFound)
      return
    }
    f, err := os.Open(d.Path)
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
    name := d.FileName
    if name == "" {
      name = "result"
    }
    log.Printf("history AUDIT: download job=%s type=%s owner=%s cluster=%s target=%s/%s file=%s size=%d from=%s",
      d.Record.JobID, d.Record.Kind, d.Record.Owner, d.Record.Cluster, d.Record.Namespace, d.Record.Pod, name, st.Size(), r.RemoteAddr)
    ctype := "application/octet-stream"
    if d.Record.Kind == history.KindThread {
      ctype = "text/plain; charset=utf-8"
    }
    w.Header().Set("Content-Type", ctype)
    w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
    w.Header().Set("Cache-Control", "no-store")
    http.ServeContent(w, r, name, st.ModTime(), f)
  }
}

// ---- recording wrapper for POST /api/captures/start ----------------------------------------------------------------

type teeWriter struct {
  http.ResponseWriter
  status int
  buf    bytes.Buffer
}

func (t *teeWriter) WriteHeader(code int) {
  if t.status == 0 {
    t.status = code
  }
  t.ResponseWriter.WriteHeader(code)
}

func (t *teeWriter) Write(p []byte) (int, error) {
  if t.status == 0 {
    t.status = http.StatusOK
  }
  if t.buf.Len() < 1<<20 {
    t.buf.Write(p)
  }
  return t.ResponseWriter.Write(p)
}

type captureStartRequestView struct {
  Namespace  string `json:"namespace"`
  Deployment string `json:"deployment"`
  RouterPods []struct {
    Name string `json:"name"`
  } `json:"router_pods"`
}

type captureStartResponseView struct {
  CaptureID string `json:"capture_id"`
  Pods      []struct {
    TargetPod string `json:"target_pod"`
    Status    string `json:"status"`
    Error     string `json:"error"`
  } `json:"pods"`
}

// NewRecordingCaptureStart wraps the existing start-capture handler without changing it. The response goes to the
// browser exactly as before; afterwards the wrapper records who started the capture so it can appear in History.
func NewRecordingCaptureStart(next http.HandlerFunc, s *history.Store) http.HandlerFunc {
  return func(w http.ResponseWriter, r *http.Request) {
    ac := middleware.GetAuthContext(r.Context())
    body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
    r.Body.Close()
    r.Body = io.NopCloser(bytes.NewReader(body))
    tw := &teeWriter{ResponseWriter: w}
    next(tw, r)
    if ac == nil || tw.status != http.StatusOK {
      return
    }
    var resp captureStartResponseView
    if json.Unmarshal(tw.buf.Bytes(), &resp) != nil || resp.CaptureID == "" {
      return
    }
    var req captureStartRequestView
    _ = json.Unmarshal(body, &req)
    u, err := k8s.ValidateToken(ac.ClusterURL, ac.Token)
    if err != nil {
      log.Printf("WARNING: history: capture %s was started but the user could not be resolved: %v", resp.CaptureID, err)
      return
    }
    routers := map[string]bool{}
    for _, p := range req.RouterPods {
      routers[p.Name] = true
    }
    for _, p := range resp.Pods {
      ns, dep := req.Namespace, req.Deployment
      if routers[p.TargetPod] {
        ns, dep = "openshift-ingress", "router-default"
      }
      s.RecordTCPStart(history.TCPStart{
        CaptureID: resp.CaptureID, Cluster: ac.ClusterName, Owner: u.Username, Namespace: ns, Deployment: dep,
        Pod: p.TargetPod, IsRouter: routers[p.TargetPod], Status: p.Status, Error: p.Error,
      })
    }
  }
}


