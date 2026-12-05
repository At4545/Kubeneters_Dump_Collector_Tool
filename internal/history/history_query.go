package history

import (
  "os"
  "sort"
  "strings"
  "time"
)

const (
  defaultPageSize = 10
  maxPageSize     = 100
)

func (r Record) duration(now time.Time) int64 {
  if r.StartedAt.IsZero() {
    return 0
  }
  end := r.FinishedAt
  if end.IsZero() {
    end = now
  }
  if end.Before(r.StartedAt) {
    return 0
  }
  return int64(end.Sub(r.StartedAt).Seconds())
}

func fmtTime(t time.Time) string {
  if t.IsZero() {
    return ""
  }
  return t.UTC().Format(time.RFC3339)
}

// fileState reports whether the result file/directory of a finished collection can still be downloaded.
func fileState(r Record, group string) (downloadable, expired bool) {
  if group != GroupCompleted {
    return false, false
  }
  if r.Kind == KindTCP && r.Extraction != "extracted" {
    return false, false
  }
  if r.FilePath == "" {
    return false, r.Kind == KindTCP // a TCP capture without a recorded location is not downloadable
  }
  if _, err := os.Stat(r.FilePath); err != nil {
    return false, true
  }
  return true, false
}

func (s *Store) view(r Record, now time.Time) View {
  g := Group(r.Kind, r.Status, r.Extraction)
  dl, exp := fileState(r, g)
  return View{
    JobID: r.JobID, Type: r.Kind, Cluster: r.Cluster, Namespace: r.Namespace, Deployment: r.Deployment, Pod: r.Pod,
    Container: r.Container, IsRouter: r.IsRouter, RequestedBy: r.Owner, Status: r.Status, StatusGroup: g, Extraction: r.Extraction,
    StartedAt: fmtTime(r.StartedAt), FinishedAt: fmtTime(r.FinishedAt), DurationSec: r.duration(now),
    FileName: r.FileName, SizeBytes: r.SizeBytes, Downloadable: dl, FileExpired: exp, Error: r.Error, Warning: r.Warning,
  }
}

func matches(r Record, q Query, search string) bool {
  if r.Cluster != q.Cluster || r.Owner != q.Owner {
    return false
  }
  if q.Kind != "" && r.Kind != q.Kind {
    return false
  }
  if q.Group != "" && Group(r.Kind, r.Status, r.Extraction) != q.Group {
    return false
  }
  if search == "" {
    return true
  }
  for _, f := range []string{r.JobID, r.Namespace, r.Deployment, r.Pod, r.Container} {
    if strings.Contains(strings.ToLower(f), search) {
      return true
    }
  }
  return false
}

func lessFor(sortKey string, now time.Time) func(a, b Record) int {
  cmpStr := func(x, y string) int { return strings.Compare(strings.ToLower(x), strings.ToLower(y)) }
  cmpInt := func(x, y int64) int {
    switch {
    case x < y:
      return -1
    case x > y:
      return 1
    }
    return 0
  }
  switch sortKey {
  case "job_id":
    return func(a, b Record) int { return cmpStr(a.JobID, b.JobID) }
  case "type":
    return func(a, b Record) int { return cmpStr(a.Kind, b.Kind) }
  case "status":
    return func(a, b Record) int {
      return cmpStr(Group(a.Kind, a.Status, a.Extraction)+"/"+a.Status, Group(b.Kind, b.Status, b.Extraction)+"/"+b.Status)
    }
  case "namespace":
    return func(a, b Record) int { return cmpStr(a.Namespace, b.Namespace) }
  case "pod":
    return func(a, b Record) int { return cmpStr(a.Pod, b.Pod) }
  case "container":
    return func(a, b Record) int { return cmpStr(a.Container, b.Container) }
  case "requested_by":
    return func(a, b Record) int { return cmpStr(a.Owner, b.Owner) }
  case "cluster":
    return func(a, b Record) int { return cmpStr(a.Cluster, b.Cluster) }
  case "duration":
    return func(a, b Record) int { return cmpInt(a.duration(now), b.duration(now)) }
  case "size":
    return func(a, b Record) int { return cmpInt(a.SizeBytes, b.SizeBytes) }
  default: // started_at
    return func(a, b Record) int { return cmpInt(a.StartedAt.UnixNano(), b.StartedAt.UnixNano()) }
  }
}

// Query returns one page of the records that belong to q.Owner on q.Cluster. Both are required.
func (s *Store) Query(q Query) Page {
  if q.PageSize <= 0 {
    q.PageSize = defaultPageSize
  }
  if q.PageSize > maxPageSize {
    q.PageSize = maxPageSize
  }
  if q.Page < 1 {
    q.Page = 1
  }
  empty := Page{Items: []View{}, Total: 0, Page: 1, PageSize: q.PageSize, Pages: 1}
  if q.Owner == "" || q.Cluster == "" {
    return empty
  }
  if q.Kind != "" && !validKind(q.Kind) {
    return empty
  }
  if q.Group != "" && !validGroup(q.Group) {
    return empty
  }
  search := strings.ToLower(strings.TrimSpace(q.Search))
  now := s.now()

  s.mu.RLock()
  rows := make([]Record, 0, 32)
  for _, e := range s.entries {
    if matches(e.rec, q, search) {
      rows = append(rows, e.rec)
    }
  }
  s.mu.RUnlock()

  cmp := lessFor(q.Sort, now)
  desc := q.Dir != "asc"
  sort.SliceStable(rows, func(i, j int) bool {
    c := cmp(rows[i], rows[j])
    if c == 0 { // stable, predictable tie-break: newest first, then key
      if !rows[i].StartedAt.Equal(rows[j].StartedAt) {
        return rows[i].StartedAt.After(rows[j].StartedAt)
      }
      return rows[i].Key < rows[j].Key
    }
    if desc {
      return c > 0
    }
    return c < 0
  })

  total := len(rows)
  pages := (total + q.PageSize - 1) / q.PageSize
  if pages < 1 {
    pages = 1
  }
  if q.Page > pages {
    q.Page = pages
  }
  start := (q.Page - 1) * q.PageSize
  end := start + q.PageSize
  if end > total {
    end = total
  }
  items := make([]View, 0, end-start)
  for _, r := range rows[start:end] {
    items = append(items, s.view(r, now))
  }
  return Page{Items: items, Total: total, Page: q.Page, PageSize: q.PageSize, Pages: pages}
}


