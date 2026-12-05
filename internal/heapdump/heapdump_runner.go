package heapdump

import (
  "context"
  "errors"
  "fmt"
  "io"
  "os"
  "strconv"
  "strings"
  "time"

  "github.com/openshift-tcpdump/openshift-tcpdump/internal/diag"
)

// hprofMagic is the start of every HotSpot .hprof file ("JAVA PROFILE 1.0.1" / "1.0.2").
const hprofMagic = "JAVA PROFILE 1.0"

// Retry policy for deleting the in-container dump file (variables so tests can shorten the delay).
var (
  removeRetries    = 3
  removeRetryDelay = 2 * time.Second
)

// hooks lets the runner report progress without knowing about the Manager.
type hooks struct {
  stage    func(string)
  progress func(done, total int64)
  warn     func(string)
}

// capWriter forwards to w, counts bytes, refuses to exceed max, and reports progress about every MB.
type capWriter struct {
  w        io.Writer
  max      int64
  n        int64
  lastRep  int64
  onReport func(done int64)
}

func (c *capWriter) Write(p []byte) (int, error) {
  if c.n+int64(len(p)) > c.max {
    return 0, errors.New("received more data than the reported file size")
  }
  n, err := c.w.Write(p)
  c.n += int64(n)
  if c.onReport != nil && c.n-c.lastRep >= 1<<20 {
    c.lastRep = c.n
    c.onReport(c.n)
  }
  return n, err
}

// runText runs argv with the configured exec and returns stdout as a string (capped at maxBytes).
func (m *Manager) runText(ctx context.Context, t diag.Target, argv []string, maxBytes int) (string, diag.ExecResult, error) {
  buf := &limitedBuffer{max: maxBytes}
  res, err := m.cfg.Exec(ctx, t, argv, buf)
  return buf.String(), res, err
}

// remoteSize returns the size of a file inside the container: `wc -c`, then `stat -c %s` as a fallback.
func (m *Manager) remoteSize(ctx context.Context, t diag.Target, path string) (uint64, error) {
  var lastErr string
  for _, argv := range [][]string{{"wc", "-c", path}, {"stat", "-c", "%s", path}} {
    txt, res, err := m.runText(ctx, t, argv, 4<<10)
    if ctx.Err() != nil {
      return 0, ctx.Err()
    }
    if err != nil {
      lastErr = err.Error()
      continue
    }
    if res.ExitCode != 0 {
      lastErr = fmt.Sprintf("%s exited %d: %s", argv[0], res.ExitCode, res.Stderr)
      continue
    }
    f := strings.Fields(txt)
    if len(f) == 0 {
      lastErr = argv[0] + " printed nothing"
      continue
    }
    n, perr := strconv.ParseUint(f[0], 10, 64)
    if perr != nil {
      lastErr = fmt.Sprintf("unexpected output from %s: %q", argv[0], txt)
      continue
    }
    return n, nil
  }
  return 0, fmt.Errorf("could not read the size of the dump file in the container (%s)", lastErr)
}

// runHeapDump is the defensive heap-dump algorithm:
//
//  1. Probe      jcmd or jmap present, /tmp writable, exactly one JVM (checked by the caller)
//  2. Estimate   jcmd GC.heap_info -> bytes in use; unknown => the whole size limit is reserved
//  3. Plan       need = estimate x 1.25; refuse if > size limit, > container /tmp free, > backend volume free
//  4. Dump       jcmd GC.heap_dump (or jmap -dump) to a server-named file in /tmp
//  5. Size       wc -c on the remote file: non-empty, within the limit, fits the backend volume (105%)
//  6. Transfer   cat -> .part file, capped at remote size + 1 byte
//  7. Verify     byte count equals the remote size and the file starts with "JAVA PROFILE 1.0"
//  8. Cleanup    rm -f the in-container file (always, retried); warn loudly if that fails
//
// Returns the tool name used.
func (m *Manager) runHeapDump(ctx context.Context, t diag.Target, jvm *JVMInfo, pid int, jobID string,
  o Options, out *os.File, localDir string, h hooks) (string, error) {

  jcmd, hasJcmd := jvm.Tools["jcmd"]
  jmap, hasJmap := jvm.Tools["jmap"]
  if !hasJcmd && !hasJmap {
    return "", errors.New("neither jcmd nor jmap was found in the container; a JDK (or at least those tools) is required for heap dumps")
  }
  if !jvm.TmpWritable {
    return "", errors.New("/tmp is not writable in the container; the JVM cannot create the heap dump file there")
  }
 
 
  maxBytes := uint64(o.MaxSizeMB) << 20
  pidStr := strconv.Itoa(pid)

  // 2. Estimate
  h.stage("Estimating heap size")
  need := maxBytes // unknown estimate => reserve the whole limit
  estimated := false
  if hasJcmd {
    txt, res, err := m.runText(ctx, t, []string{jcmd, pidStr, "GC.heap_info"}, 64<<10)
    if ctx.Err() != nil {
      return "", ctx.Err()
    }
    if err == nil && res.ExitCode == 0 {
      if used, perr := ParseHeapUsed(txt); perr == nil {
        estimated = true
        need = used + used/4 // x1.25
        if need > maxBytes {
          return "", fmt.Errorf("the heap in use is about %d MB (x1.25 = %d MB), above your size limit of %d MB; raise the limit or lower it only if you are sure",
            used>>20, need>>20, o.MaxSizeMB)
        }
      }
    }
  }

  // 3. Plan
  if jvm.TmpFreeKB < 0 {
    return "", errors.New("could not determine the free space in the container's /tmp; refusing to start a heap dump")
  }
  if uint64(jvm.TmpFreeKB)<<10 < need {
    basis := "estimated from the heap in use"
    if !estimated {
      basis = "the heap size could not be estimated, so the whole size limit is reserved"
    }
    return "", fmt.Errorf("the container's /tmp has %d MB free but about %d MB is needed (%s)", jvm.TmpFreeKB>>10, need>>20, basis)
  }
  if err := checkDisk(localDir, need); err != nil {
    return "", err
  }

  // 4. Dump
  remote := "/tmp/heapdump-" + jobID + ".hprof" // server-generated (hex only), never user input
  dumpStarted := false
  defer func() {
    if !dumpStarted {
      return
    }
    // Fresh context: the job may have been cancelled or timed out.
    cctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
    defer cancel()
    var last string
    for i := 0; i < removeRetries; i++ {
      res, err := m.cfg.Exec(cctx, t, []string{"rm", "-f", remote}, nil)
      if err == nil && res.ExitCode == 0 {
        return
      }
      if err != nil {
        last = err.Error()
      } else {
        last = fmt.Sprintf("exit %d: %s", res.ExitCode, res.Stderr)
      }
      time.Sleep(removeRetryDelay)
    }
    h.warn(fmt.Sprintf("ACTION NEEDED: could not delete %s in pod %s/%s (container %s): %s. "+
      "Remove it manually: oc exec -n %s %s -c %s -- rm -f %s",
      remote, t.Namespace, t.Pod, t.Container, last, t.Namespace, t.Pod, t.Container, remote))
  }()

  h.stage("Dumping heap (the JVM is paused while this runs)")
  var argv []string
  var tool string
  if hasJcmd {
    tool = "jcmd"
    argv = []string{jcmd, pidStr, "GC.heap_dump"}
    if o.AllObjects {
      argv = append(argv, "-all=true")
    }
    argv = append(argv, remote)
  } else {
    tool = "jmap"
    opt := "-dump:live,format=b,file=" + remote
    if o.AllObjects {
      opt = "-dump:format=b,file=" + remote
    }
    argv = []string{jmap, opt, pidStr}
  }
  dumpStarted = true
  txt, res, err := m.runText(ctx, t, argv, 64<<10)
  if err != nil {
    if ctx.Err() != nil {
      return tool, ctx.Err()
    }
    return tool, errors.New(explainExecError(t, err))
  }
  if res.ExitCode != 0 || !strings.Contains(txt, "Heap dump file created") {
    return tool, fmt.Errorf("%s did not report success (exit %d): %s", tool, res.ExitCode,
      explainAttachError(res.Stderr+"\n"+txt))
  }

  // 5. Size
  h.stage("Checking dump size")
  size, err := m.remoteSize(ctx, t, remote)
  if err != nil {
    if ctx.Err() != nil {
      return tool, ctx.Err()
    }
    return tool, err
  }
  if size == 0 {
    return tool, errors.New("the heap dump file in the container is empty")
  }
  if size > maxBytes {
    return tool, fmt.Errorf("the heap dump is %d MB, above your size limit of %d MB; transfer refused", size>>20, o.MaxSizeMB)
  }
  if err := checkDisk(localDir, size+size/20); err != nil { // 105%
    return tool, err
  }

  // 6. Transfer
  h.stage("Downloading heap dump")
  h.progress(0, int64(size))
  cw := &capWriter{w: out, max: int64(size) + 1, onReport: func(done int64) { h.progress(done, int64(size)) }}
  res, err = m.cfg.Exec(ctx, t, []string{"cat", remote}, cw)
  if err != nil {
    if ctx.Err() != nil {
      return tool, ctx.Err()
    }
    return tool, fmt.Errorf("transfer failed after %d MB: %s", cw.n>>20, explainExecError(t, err))
  }
  if res.ExitCode != 0 {
    return tool, fmt.Errorf("cat failed (exit %d): %s", res.ExitCode, res.Stderr)
  }
  h.progress(cw.n, int64(size))

  // 7. Verify
  if uint64(cw.n) != size {
    return tool, fmt.Errorf("received %d bytes but the file in the container is %d bytes", cw.n, size)
  }
  if err := out.Sync(); err != nil {
    return tool, err
  }
  hdr := make([]byte, len(hprofMagic))
  if _, err := out.ReadAt(hdr, 0); err != nil || string(hdr) != hprofMagic {
    return tool, errors.New("the downloaded file is not a valid HPROF (missing the 'JAVA PROFILE 1.0' header)")
  }
  return tool, nil
}


