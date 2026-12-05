//go:build windows

package heapdump

import (
  "syscall"
  "unsafe"
)

var procGetDiskFreeSpaceExW = syscall.NewLazyDLL("kernel32.dll").NewProc("GetDiskFreeSpaceExW")

// freeBytes returns the bytes available to the calling user on the volume holding path
// (Windows has no statfs; this is used when the backend runs locally on a developer machine).
func freeBytes(path string) (uint64, error) {
  p, err := syscall.UTF16PtrFromString(path)
  if err != nil {
    return 0, err
  }
  var avail, total, totalFree uint64
  r, _, callErr := procGetDiskFreeSpaceExW.Call(
    uintptr(unsafe.Pointer(p)),
    uintptr(unsafe.Pointer(&avail)),
    uintptr(unsafe.Pointer(&total)),
    uintptr(unsafe.Pointer(&totalFree)),
  )
  if r == 0 {
    return 0, callErr
  }
  return avail, nil
}
 

