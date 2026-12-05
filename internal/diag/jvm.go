package diag

import (
  "fmt"
  "regexp"
  "sort"
  "strconv"
  "strings"
)

// discoverScript is a FIXED, read-only shell script run inside the container with `sh -c`.
// No user input is ever interpolated into it.
const discoverScript = `
for t in jcmd jstack; do
  p=$(command -v "$t" 2>/dev/null)
  if [ -z "$p" ] && [ -n "$JAVA_HOME" ] && [ -x "$JAVA_HOME/bin/$t" ]; then p="$JAVA_HOME/bin/$t"; fi
  if [ -n "$p" ]; then echo "TOOL $t $p"; fi
done
for d in /proc/[0-9]*; do
  e=$(readlink "$d/exe" 2>/dev/null)
  case "$e" in */java) echo "PID ${d#/proc/}";; esac
done
if [ -w /tmp ]; then echo "TMPW 1"; fi
id -u 2>/dev/null | awk '{print "UID " $1}'
exit 0
`

// JVMInfo is the parsed result of discoverScript.
type JVMInfo struct {
  Tools       map[string]string // jcmd/jstack -> absolute path
  PIDs        []int
  TmpWritable bool
  UID         int
}

var safeToolPath = regexp.MustCompile(`^/[A-Za-z0-9_./+\-]+$`)

// ParseDiscovery strictly parses discoverScript output. Tool paths must be absolute and
// contain only [A-Za-z0-9_./+-]; PIDs must be positive integers. Unknown lines are ignored.
func ParseDiscovery(out string) *JVMInfo {
  info := &JVMInfo{Tools: map[string]string{}, UID: -1}
  for _, line := range strings.Split(out, "\n") {
    line = strings.TrimSpace(line)
    if line == "" {
      continue
    }
    parts := strings.SplitN(line, " ", 3)
    switch parts[0] {
    case "TOOL":
      if len(parts) == 3 && (parts[1] == "jcmd" || parts[1] == "jstack") &&
        safeToolPath.MatchString(parts[2]) {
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

// explainAttachError recognises common JVM attach failures.
func explainAttachError(text string) string {
  l := strings.ToLower(text)
  switch {
  case strings.Contains(l, "attachnotsupportedexception"), strings.Contains(l, "disableattachmechanism"):
    return "The JVM has attach disabled (-XX:+DisableAttachMechanism); jcmd/jstack cannot connect."
  case strings.Contains(l, "unable to open socket file"), strings.Contains(l, "doesn't respond"), strings.Contains(l, "target process"):
    return "Could not attach to the JVM. Typical causes: the exec user differs from the JVM user, /tmp is not writable, or the JVM is not responding."
  case strings.Contains(l, "permission denied"):
    return "Permission denied while attaching to the JVM (different user or read-only /tmp)."
  }
  t := strings.TrimSpace(text)
  if len(t) > 400 {
    t = t[:400] + "..."
  }
  return t
}


