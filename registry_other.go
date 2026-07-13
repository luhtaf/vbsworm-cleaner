//go:build !windows

package main

// cleanRunKeys: no-op di luar Windows (registry hanya ada di Windows).
// Ada agar build/test di macOS/Linux tetap jalan.
func (c *Cleaner) cleanRunKeys() {}
