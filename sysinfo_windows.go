//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

// memoryStatusEx mirror struct MEMORYSTATUSEX (kernel32).
type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

// totalRAMBytes mengembalikan total RAM fisik (byte) via GlobalMemoryStatusEx.
// 0 jika gagal. Stdlib only (syscall), tanpa dependensi eksternal.
func totalRAMBytes() uint64 {
	var m memoryStatusEx
	m.Length = uint32(unsafe.Sizeof(m))
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx")
	r, _, _ := proc.Call(uintptr(unsafe.Pointer(&m)))
	if r == 0 {
		return 0
	}
	return m.TotalPhys
}
