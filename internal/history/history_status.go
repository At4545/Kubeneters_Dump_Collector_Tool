package history

// Group maps a raw backend status to the status group shown in the portal.
//
//  thread / heap : queued, in_progress, complete, error, timed_out, cancelled
//  TCP           : not_started, in_progress, stopping, complete (+ extraction), error, timed_out, stopped
//
// This must stay in step with statusInfo() in the portal's index.html.
func Group(kind, status, extraction string) string {
  switch status {
  case "queued", "not_started":
    return GroupPending
  case "in_progress", "stopping":
    return GroupRunning
  case "complete":
    if kind == KindTCP {
      switch extraction {
      case "pending", "extracting":
        return GroupRunning
      case "failed":
        return GroupFailed
      }
    }
    return GroupCompleted
  case "error", "timed_out":
    return GroupFailed
  case "cancelled", "stopped":
    return GroupCancelled
  default:
    return GroupPending
  }
}

// IsTerminal reports whether the collection has reached a final state.
func IsTerminal(kind, status, extraction string) bool {
  switch Group(kind, status, extraction) {
  case GroupCompleted, GroupFailed, GroupCancelled:
    return true
  }
  return false
}

// KeyFor builds the unique record key.
func KeyFor(kind, jobID, pod string) string {
  if kind == KindTCP {
    return jobID + "|" + pod
  }
  return jobID
}

func validKind(k string) bool { return k == KindThread || k == KindHeap || k == KindTCP }

func validGroup(g string) bool {
  switch g {
  case GroupPending, GroupRunning, GroupCompleted, GroupFailed, GroupCancelled:
    return true
  }
  return false
}


