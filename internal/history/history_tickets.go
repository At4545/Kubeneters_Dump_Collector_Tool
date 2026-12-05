package history

import (
  "crypto/rand"
  "encoding/hex"
  "errors"
  "os"
  "path/filepath"
  "strings"
  "time"
)

// Errors returned by the download ticket functions.
var (
  ErrNotFound   = errors.New("history record not found")
  ErrNotAllowed = errors.New("this kind of result cannot be downloaded through history")
  ErrNoFile     = errors.New("the result file is no longer available")
  ErrBadTicket  = errors.New("download link is invalid or expired")
)

const ticketTTL = 2 * time.Minute

type ticket struct {
  key     string
  expires time.Time
}

// Download describes a file that may be served.
type Download struct {
  Path     string
  FileName string
  Record   Record
}

func randomToken() string {
  b := make([]byte, 16)
  if _, err := rand.Read(b); err != nil {
    panic("crypto/rand failed: " + err.Error())
  }
  return hex.EncodeToString(b)
}

// within reports whether path lies inside root (both cleaned, no ".." escape).
func within(path, root string) bool {
  if root == "" {
    return false
  }
  rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(path))
  if err != nil || rel == "." || filepath.IsAbs(rel) {
    return false
  }
  return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (s *Store) allowedPath(p string) bool {
  for _, r := range s.opts.AllowedRoots {
    if within(p, r) {
      return true
    }
  }
  return false
}

// resolve checks that the record belongs to (cluster, owner) and that its file can still be served.
func (s *Store) resolve(cluster, owner, jobID string) (Record, error) {
  if cluster == "" || owner == "" {
    return Record{}, ErrNotFound
  }
  s.mu.RLock()
  e, ok := s.entries[jobID] // thread/heap records are keyed by job id
  s.mu.RUnlock()
  if !ok || e.rec.Cluster != cluster || e.rec.Owner != owner {
    return Record{}, ErrNotFound
  }
  r := e.rec
  if r.Kind == KindTCP {
    return Record{}, ErrNotAllowed
  }
  if Group(r.Kind, r.Status, r.Extraction) != GroupCompleted || r.FilePath == "" {
    return Record{}, ErrNoFile
  }
  if !s.allowedPath(r.FilePath) {
    return Record{}, ErrNoFile
  }
  st, err := os.Stat(r.FilePath)
  if err != nil || st.IsDir() {
    return Record{}, ErrNoFile
  }
  return r, nil
}

// IssueTicket creates a one-time download link token (valid 2 minutes) for a thread/heap result that belongs to the
// given user on the given cluster. TCP captures keep using the capture download endpoint.
func (s *Store) IssueTicket(cluster, owner, jobID string) (string, error) {
  r, err := s.resolve(cluster, owner, jobID)
  if err != nil {
    return "", err
  }
  s.tmu.Lock()
  defer s.tmu.Unlock()
  now := s.now()
  for k, t := range s.tickets {
    if now.After(t.expires) {
      delete(s.tickets, k)
    }
  }
  tk := randomToken()
  s.tickets[tk] = ticket{key: r.Key, expires: now.Add(ticketTTL)}
  return tk, nil
}

// RedeemTicket consumes a ticket and returns the file to serve. The path is re-validated at download time.
func (s *Store) RedeemTicket(tk string) (Download, error) {
  s.tmu.Lock()
  t, ok := s.tickets[tk]
  delete(s.tickets, tk) // single use
  s.tmu.Unlock()
  if !ok || s.now().After(t.expires) {
    return Download{}, ErrBadTicket
  }
  s.mu.RLock()
  e, ok := s.entries[t.key]
  s.mu.RUnlock()
  if !ok {
    return Download{}, ErrNotFound
  }
  r, err := s.resolve(e.rec.Cluster, e.rec.Owner, e.rec.Key)
  if err != nil {
    return Download{}, err
  }
  return Download{Path: r.FilePath, FileName: r.FileName, Record: r}, nil
}


