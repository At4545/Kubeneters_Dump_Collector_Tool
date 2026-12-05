package history

import (
  "crypto/sha256"
  "encoding/hex"
  "encoding/json"
  "fmt"
  "log"
  "os"
  "path/filepath"
  "strings"
  "sync"
  "time"
)

// Options configures a Store.
type Options struct {
  Dir          string        // where records are persisted; "" = keep in memory only
  Retention    time.Duration // how long records are kept (default 7 days)
  AllowedRoots []string      // directories history downloads may be served from
  Now          func() time.Time
}

type entry struct {
  rec Record
  raw []byte // last bytes written to disk (to skip identical rewrites)
}

// Store holds the records in memory and mirrors them to disk.
type Store struct {
  opts Options
  now  func() time.Time

  mu      sync.RWMutex
  entries map[string]*entry

  tmu     sync.Mutex
  tickets map[string]ticket
}

const (
  defaultRetention = 7 * 24 * time.Hour
  interruptedMsg   = "Interrupted: the backend restarted while this collection was running."
  lostCaptureMsg   = "The capture session is no longer known to the backend (it restarted), so the final result is unknown."
)

// Open creates a Store, loads existing records and marks interrupted thread/heap jobs as failed.
func Open(o Options) (*Store, error) {
  if o.Retention <= 0 {
    o.Retention = defaultRetention
  }
  s := &Store{opts: o, now: o.Now, entries: map[string]*entry{}, tickets: map[string]ticket{}}
  if s.now == nil {
    s.now = time.Now
  }
  if o.Dir == "" {
    return s, nil
  }
  if err := os.MkdirAll(o.Dir, 0o750); err != nil {
    return nil, fmt.Errorf("creating history directory %s: %w", o.Dir, err)
  }
  files, err := os.ReadDir(o.Dir)
  if err != nil {
    return nil, fmt.Errorf("reading history directory %s: %w", o.Dir, err)
  }
  for _, f := range files {
    if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") {
      continue
    }
    raw, err := os.ReadFile(filepath.Join(o.Dir, f.Name()))
    if err != nil {
      log.Printf("WARNING: history: reading %s: %v", f.Name(), err)
      continue
    }
    var r Record
    if err := json.Unmarshal(raw, &r); err != nil || r.Key == "" || !validKind(r.Kind) {
      log.Printf("WARNING: history: ignoring unreadable record %s", f.Name())
      continue
    }
    s.entries[r.Key] = &entry{rec: r, raw: raw}
  }
  // A thread/heap job cannot survive a backend restart: whatever was still running is lost.
  now := s.now()
  for _, e := range s.entries {
    r := e.rec
    if r.Kind != KindTCP && !IsTerminal(r.Kind, r.Status, r.Extraction) {
      r.Status, r.Error, r.FinishedAt, r.UpdatedAt = "error", interruptedMsg, now, now
      s.setLocked(e, r)
    }
  }
  return s, nil
}

func fileName(key string) string {
  sum := sha256.Sum256([]byte(key))
  return hex.EncodeToString(sum[:])[:32] + ".json"
}

// setLocked replaces the entry's record and persists it if it changed. The caller holds s.mu (or is single-threaded).
func (s *Store) setLocked(e *entry, r Record) {
  e.rec = r
  if s.opts.Dir == "" {
    return
  }
  raw, err := json.Marshal(r)
  if err != nil {
    log.Printf("WARNING: history: encoding record %s: %v", r.Key, err)
    return
  }
  if string(raw) == string(e.raw) {
    return
  }
  path := filepath.Join(s.opts.Dir, fileName(r.Key))
  tmp := path + ".tmp"
  if err := os.WriteFile(tmp, raw, 0o640); err != nil {
    log.Printf("WARNING: history: writing %s: %v", tmp, err)
    return
  }
  if err := os.Rename(tmp, path); err != nil {
    log.Printf("WARNING: history: replacing %s: %v", path, err)
    os.Remove(tmp)
    return
  }
  e.raw = raw
}

// normalise fills derived fields: FinishedAt follows the terminal state, UpdatedAt is stamped.
func (s *Store) normalise(r Record, prev *Record) Record {
  now := s.now()
  if r.StartedAt.IsZero() {
    r.StartedAt = now
  }
  if IsTerminal(r.Kind, r.Status, r.Extraction) {
    if r.FinishedAt.IsZero() {
      if prev != nil && !prev.FinishedAt.IsZero() {
        r.FinishedAt = prev.FinishedAt
      } else {
        r.FinishedAt = now
      }
    }
  } else {
    r.FinishedAt = time.Time{}
  }
  r.UpdatedAt = now
  return r
}

// Put creates or replaces a record (used by the thread/heap observers and when a TCP capture is started).
func (s *Store) Put(r Record) {
  if r.Key == "" {
    r.Key = KeyFor(r.Kind, r.JobID, r.Pod)
  }
  if r.Key == "" || !validKind(r.Kind) {
    return
  }
  s.mu.Lock()
  defer s.mu.Unlock()
  e, ok := s.entries[r.Key]
  if !ok {
    e = &entry{}
    s.entries[r.Key] = e
    s.setLocked(e, s.normalise(r, nil))
    return
  }
  // ownership never changes once a record exists
  r.Owner, r.Cluster = e.rec.Owner, e.rec.Cluster
  prev := e.rec
  s.setLocked(e, s.normalise(r, &prev))
}

// Update changes selected fields of an existing record. It reports whether the record exists.
func (s *Store) Update(key string, fn func(*Record)) bool {
  s.mu.Lock()
  defer s.mu.Unlock()
  e, ok := s.entries[key]
  if !ok {
    return false
  }
  r := e.rec
  owner, cluster, kind := r.Owner, r.Cluster, r.Kind
  fn(&r)
  r.Owner, r.Cluster, r.Kind, r.Key = owner, cluster, kind, e.rec.Key
  prev := e.rec
  next := s.normalise(r, &prev)
  if sameContent(prev, next) {
    return true
  }
  s.setLocked(e, next)
  return true
}



// sameContent compares two records ignoring UpdatedAt, so an unchanged TCP poll does not rewrite files.
func sameContent(a, b Record) bool {
  a.UpdatedAt, b.UpdatedAt = time.Time{}, time.Time{}
  return a == b
}

// Get returns a copy of one record.
func (s *Store) Get(key string) (Record, bool) {
  s.mu.RLock()
  defer s.mu.RUnlock()
  e, ok := s.entries[key]
  if !ok {
    return Record{}, false
  }
  return e.rec, true
}

// Len returns the number of stored records.
func (s *Store) Len() int {
  s.mu.RLock()
  defer s.mu.RUnlock()
  return len(s.entries)
}

// ReconcileTCP marks unfinished TCP records that the capture manager no longer knows as failed.
// seen holds the keys of every TCP pod the manager currently has.
func (s *Store) ReconcileTCP(seen map[string]bool) int {
  s.mu.Lock()
  defer s.mu.Unlock()
  n := 0
  now := s.now()
  for key, e := range s.entries {
    r := e.rec
    if r.Kind != KindTCP || seen[key] || IsTerminal(r.Kind, r.Status, r.Extraction) {
      continue
    }
    r.Status, r.Error, r.FinishedAt, r.UpdatedAt = "error", lostCaptureMsg, now, now
    s.setLocked(e, r)
    n++
  }
  return n
}

// Purge deletes records older than the retention period (measured from when they finished, or started if unfinished).
func (s *Store) Purge() int {
  s.mu.Lock()
  defer s.mu.Unlock()
  cut := s.now().Add(-s.opts.Retention)
  n := 0
  for key, e := range s.entries {
    ref := e.rec.FinishedAt
    if ref.IsZero() {
      ref = e.rec.StartedAt
    }
    if ref.After(cut) {
      continue
    }
    if s.opts.Dir != "" {
      if err := os.Remove(filepath.Join(s.opts.Dir, fileName(key))); err != nil && !os.IsNotExist(err) {
        log.Printf("WARNING: history: deleting record %s: %v", key, err)
        continue
      }
    }
    delete(s.entries, key)
    n++
  }
  return n
}

// RetentionDays reports the retention period in whole days (rounded up).
func (s *Store) RetentionDays() int {
  d := int((s.opts.Retention + 24*time.Hour - 1) / (24 * time.Hour))
  if d < 1 {
    d = 1
  }
  return d
}


