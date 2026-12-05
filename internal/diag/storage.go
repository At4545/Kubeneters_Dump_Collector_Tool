package diag

import (
  "encoding/json"
  "fmt"
  "os"
  "path/filepath"
)

const metadataName = ".metadata.json"

// checkDisk verifies that `need` bytes fit on the PVC while keeping DiskReserveBytes free.
// freeBytes is implemented per OS (storage_unix.go, storage_windows.go).
func checkDisk(dir string, need uint64) error {
  free, err := freeBytes(dir)
  if err != nil {
    return fmt.Errorf("cannot determine free space on the backend volume: %w", err)
  }
  if free < need+DiskReserveBytes {
    return fmt.Errorf("not enough space on the backend volume: need %d MB (+%d MB reserve), only %d MB free",
      need>>20, DiskReserveBytes>>20, free>>20)
  }
  return nil
}

func writeMetadata(dir string, md Metadata) error {
  data, err := json.MarshalIndent(md, "", "  ")
  if err != nil {
    return err
  }
  return os.WriteFile(filepath.Join(dir, metadataName), data, 0o640)
}

func readMetadata(path string) (*Metadata, error) {
  data, err := os.ReadFile(path)
  if err != nil {
    return nil, err
  }
  var md Metadata
  if err := json.Unmarshal(data, &md); err != nil {
    return nil, err
  }
  return &md, nil
}

// pruneEmptyParents removes empty directories from childDir's parent up to (not including) base.
func pruneEmptyParents(childDir, base string) {
  base = filepath.Clean(base)
  dir := filepath.Dir(childDir)
  for dir != base && dir != "." && dir != "/" && len(dir) > len(base) {
    entries, err := os.ReadDir(dir)
    if err != nil || len(entries) > 0 {
      return
    }
    if os.Remove(dir) != nil {
      return
    }
    dir = filepath.Dir(dir)
  }
}


