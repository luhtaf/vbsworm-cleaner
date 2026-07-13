//go:build !windows

package main

// totalRAMBytes: di luar Windows kembalikan 0 (auto-RAM-cap dilewati).
// Cukup untuk uji build/logika di macOS/Linux; target sebenarnya Windows.
func totalRAMBytes() uint64 { return 0 }
