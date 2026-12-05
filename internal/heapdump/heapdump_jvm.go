package heapdump

import (
  "bytes"
  "fmt"
  "regexp"
  "sort"
  "strconv"
  "strings"

  "github.com/openshift-tcpdump/openshift-tcpdump/internal/diag"
)

// discoverScript is a FIXED, read-only shell script run inside the container with `sh -c`.
// No user input is ever interpolated into it.
const discoverScript = `
for t in jcmd jmap; do
  p=$(command -v "$t" 2>/dev/null)
  if [ -z "$p" ] && [ -n "$JAVA_HOME" ] && [ -x "$JAVA_HOME/bin/$t" ]; then p="$JAVA_HOME/bin/$t"; fi
  if [ -n "$p" ]; then echo "TOOL $t $p"; fi
done
for d in /proc/[0-9]*; do
  e=$(readlink "$d/exe" 2>/dev/null)
  case "$e" in */java) echo "PID ${d#/proc/}";; esac
done
if [ -w /tmp ]; then echo "TMPW 1"; fi
df -Pk /tmp 2>/dev/null | awk 'NR==2{print "TMPFREEKB " $4}'
id -u 2>/dev/null | awk '{print "UID " $1}'
exit 0
`

// JVMInfo is the parsed result of discoverScript.
type JVMInfo struct {
  Tools       map[string]string // jcmd/jmap -> absolute path
  PIDs        []int
  TmpWritable bool
  TmpFreeKB   int64 // -1 = unknown
  UID         int
}

var safeToolPath = regexp.MustCompile(`^/[A-Za-z0-9_./+\-]+$`)

// ParseDiscovery strictly parses discoverScript output. Tool paths must be absolute and
// contain only [A-Za-z0-9_./+-]; PIDs must be positive integers. Unknown lines are ignored.
func ParseDiscovery(out string) *JVMInfo {
  info := &JVMInfo{Tools: map[string]string{}, TmpFreeKB: -1, UID: -1}
  for _, line := range strings.Split(out, "\n") {
    line = strings.TrimSpace(line)
    if line == "" {
      continue
    }
    parts := strings.SplitN(line, " ", 3)
    switch parts[0] {
    case "TOOL":
      if len(parts) == 3 && (parts[1] == "jcmd" || parts[1] == "jmap") && safeToolPath.MatchString(parts[2]) {
        info.Tools[parts[1]] = parts[2]
      }
    case "PID":
      if len(parts) >= 2 {
        if n, err := strconv.Atoi(parts[1]); err == nil && n > 0 {
          info.PIDs = append(info.PIDs, n)
        }
      }
    case "TMPW":
      info.TmpWritable = true
    case "TMPFREEKB":
      if len(parts) >= 2 {
        if n, err := strconv.ParseInt(parts[1], 10, 64); err == nil && n >= 0 {
          info.TmpFreeKB = n
        }
      }
    case "UID":
      if len(parts) >= 2 {
        if n, err := strconv.Atoi(parts[1]); err == nil {
          info.UID = n
        }
      }
    }
  }
  sort.Ints(info.PIDs)
  return info
}

// SinglePID returns the one Java PID, or an error if there are zero or several.
func (j *JVMInfo) SinglePID() (int, error) {
  switch len(j.PIDs) {
  case 1:
    return j.PIDs[0], nil
  case 0:
    return 0, fmt.Errorf("no Java process was found in this container (checked /proc/*/exe)")
  default:
    return 0, fmt.Errorf("found %d Java processes (PIDs %v); automatic selection is refused", len(j.PIDs), j.PIDs)
  }
}

var (
  reUsedAfter  = regexp.MustCompile(`(?i)\bused\s+(\d+)\s*([KMG])B?\b`) // G1 / Parallel / Serial / ZGC:  "used 12288K"
  reUsedBefore = regexp.MustCompile(`(?i)\b(\d+)\s*([KMG])B?\s+used\b`) // Shenandoah:                    "12M used"
)

func unitBytes(n uint64, unit string) uint64 {
  switch strings.ToUpper(unit) {
  case "K":
    return n << 10
  case "M":
    return n << 20
  case "G":
    return n << 30
  }
  return n
}

// ParseHeapUsed extracts "bytes of Java heap in use" from `jcmd <pid> GC.heap_info`.
// Supports the G1 (also the JDK 21 "total reserved ..., committed ..., used ..." form), Parallel,
// Serial, ZGC and Shenandoah layouts. Metaspace and class space are ignored on purpose: they are
// not part of the object data in an .hprof.
func ParseHeapUsed(out string) (uint64, error) {
  var total uint64
  for _, line := range strings.Split(out, "\n") {
    l := strings.TrimSpace(line)
    if l == "" || strings.Contains(l, "Metaspace") || strings.Contains(l, "class space") {
      continue
    }
    if m := reUsedAfter.FindStringSubmatch(l); m != nil {
      n, _ := strconv.ParseUint(m[1], 10, 64)
      total += unitBytes(n, m[2])
      continue
    }
    if strings.Contains(l, "Shenandoah") {
      if m := reUsedBefore.FindStringSubmatch(l); m != nil {
        n, _ := strconv.ParseUint(m[1], 10, 64)
        total += unitBytes(n, m[2])
      }
    }
  }
  if total == 0 {
    return 0, fmt.Errorf("could not parse heap usage from GC.heap_info output")
  }
  return total, nil
}

// explainAttachError recognises common JVM attach failures.
func explainAttachError(text string) string {
  l := strings.ToLower(text)
  switch {
  case strings.Contains(l, "attachnotsupportedexception"), strings.Contains(l, "disableattachmechanism"):
    return "The JVM has attach disabled (-XX:+DisableAttachMechanism); jcmd/jmap cannot connect."
  case strings.Contains(l, "unable to open socket file"), strings.Contains(l, "doesn't respond"), strings.Contains(l, "target process"):
    return "Could not attach to the JVM. Typical causes: the exec user differs from the JVM user, /tmp is not writable, or the JVM is not responding."
  case strings.Contains(l, "permission denied"):
    return "Permission denied (the exec user differs from the JVM user, or /tmp is read-only)."
  case strings.Contains(l, "no space left"):
    return "No space left on the container's /tmp for the dump file."
  }
  t := strings.TrimSpace(text)
  if len(t) > 400 {
    t = t[:400] + "..."
  }
  return t
}

// explainExecError turns low-level exec errors into actionable messages. The wording depends on
// which identity was used, because the fix differs (RBAC for the ServiceAccount vs. the user's role).
func explainExecError(t diag.Target, err error) string {
  s := err.Error()
  l := strings.ToLower(s)
  switch {
  case strings.Contains(l, "executable file not found"),
    strings.Contains(l, "no such file or directory") && strings.Contains(l, "\"sh\""):
    return "The container is missing a command needed for the heap dump (sh, wc/stat, cat or rm). Distroless/scratch images are not supported. (" + s + ")"
  case strings.Contains(l, "http 403"), strings.Contains(l, "forbidden"):
    if t.AsServiceAccount {
      return "Forbidden: the backend ServiceAccount is not allowed to exec into pods in namespace " + t.Namespace +
        ". Grant it get/create on pods/exec there, or set HEAPDUMP_EXEC_IDENTITY=user. (" + s + ")"
    }
    return "Forbidden: your account needs 'create' permission on pods/exec in this namespace. (" + s + ")"
  case strings.Contains(l, "http 401"), strings.Contains(l, "unauthorized"):
    if t.AsServiceAccount {
      return "The API server rejected the backend ServiceAccount token. (" + s + ")"
    }
    return "Your token expired while the job was running. Start the job again with a fresh token."
  case strings.Contains(l, "not running"), strings.Contains(l, "stopped container"):
    return "The container is not running (it may have restarted, e.g. because the heap dump paused it too long). (" + s + ")"
  case strings.Contains(l, "container not found"), strings.Contains(l, "not valid for pod"), strings.Contains(l, "http 404"):
    return "Pod or container not found (it may have restarted or been replaced). (" + s + ")"
  }
  return s
}

// limitedBuffer stores at most max bytes and always reports a full write so the exec stream
// keeps draining. Check over to see whether output was dropped.
type limitedBuffer struct {
  max  int
  buf  bytes.Buffer
  over bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
  if b.over {
    return len(p), nil
  }
  if b.buf.Len()+len(p) > b.max {
    b.over = true
    return len(p), nil
  }
  b.buf.Write(p)
  return len(p), nil
}

func (b *limitedBuffer) String() string { return b.buf.String() }


