//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// Subkey autorun relatif terhadap sebuah hive user (HKCU / HKU\<tag>).
var userRunSubkeys = []string{
	`Software\Microsoft\Windows\CurrentVersion\Run`,
	`Software\Microsoft\Windows\CurrentVersion\RunOnce`,
}

// Full key autorun machine-wide (HKLM), termasuk view 32-bit.
var machineRunKeys = []string{
	`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`,
	`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`,
	`HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`,
	`HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce`,
}

// Baris value pada output `reg query`: <indent><name>  REG_xxx  <data>.
var valLineRe = regexp.MustCompile(`^\s+(.+?)\s+(REG_[A-Z_]+)\s+(.*)$`)

// Path file .vbs/.vbe di dalam data sebuah Run value.
var vbsPathRe = regexp.MustCompile(`(?i)([a-z]:\\[^"]*?\.vb[se])`)

// cleanRunKeys memindai Run/RunOnce di HKLM, HKCU (user aktif), dan SEMUA
// NTUSER hive offline. Menghapus HANYA value yang merujuk file worm (hash/
// signature) atau entri dangling wscript+.vbs; sisanya dilaporkan utk review.
func (c *Cleaner) cleanRunKeys() {
	for _, k := range machineRunKeys {
		c.scrubRunKey(k)
	}
	for _, sk := range userRunSubkeys {
		c.scrubRunKey(`HKCU\` + sk)
	}
	c.scrubOfflineHives()
}

func (c *Cleaner) scrubOfflineHives() {
	entries, err := os.ReadDir(`C:\Users`)
	if err != nil {
		return
	}
	for _, u := range entries {
		if !u.IsDir() {
			continue
		}
		hive := filepath.Join(`C:\Users`, u.Name(), "NTUSER.DAT")
		if _, err := os.Stat(hive); err != nil {
			continue
		}
		tag := "vbsworm_" + tagSanitize(u.Name())
		// Hive user aktif terkunci -> reg load gagal -> dilewati (user aktif sudah via HKCU).
		if err := runCmd("reg", "load", `HKU\`+tag, hive); err != nil {
			continue
		}
		for _, sk := range userRunSubkeys {
			c.scrubRunKey(`HKU\` + tag + `\` + sk)
		}
		// Lepas handle sebelum unload (hindari "hive is in use").
		runtime.GC()
		if err := runCmd("reg", "unload", `HKU\`+tag); err != nil {
			c.logf("WARN", "Gagal unload hive %s: %v", tag, err)
		}
	}
}

func (c *Cleaner) scrubRunKey(fullKey string) {
	out, err := exec.Command("reg", "query", fullKey).Output()
	if err != nil {
		return // key tidak ada -> abaikan
	}
	for _, line := range strings.Split(string(out), "\n") {
		m := valLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name, data := m[1], strings.TrimSpace(m[3])
		ref := vbsPathRe.FindString(data)
		if ref == "" {
			continue // value tidak merujuk .vbs/.vbe
		}
		worm, exists := fileMatchesWorm(ref)
		invokesWSH := strings.Contains(strings.ToLower(data), "wscript") ||
			strings.Contains(strings.ToLower(data), "cscript")
		switch {
		case worm:
			c.deleteRunValue(fullKey, name, ref, "file worm")
		case !exists && invokesWSH:
			c.deleteRunValue(fullKey, name, ref, "dangling wscript+.vbs")
		default:
			c.variants.Add(1)
			c.logf("VARIANT", "RUN value merujuk script (REVIEW, tak dihapus): [%s] %s = %s", fullKey, name, data)
		}
	}
}

func (c *Cleaner) deleteRunValue(key, name, ref, why string) {
	if !c.cfg.Remediate {
		c.logf("FOUND", "RUN worm-persistence (%s): [%s] %s -> %s", why, key, name, ref)
		return
	}
	if err := runCmd("reg", "delete", key, "/v", name, "/f"); err != nil {
		c.errs.Add(1)
		c.logf("ERROR", "Gagal hapus RUN value [%s] %s: %v", key, name, err)
		return
	}
	c.acted.Add(1)
	c.logf("ACTION", "HAPUS RUN value (%s): [%s] %s", why, key, name)
}

// fileMatchesWorm: true jika file cocok hash spesimen atau >= sigThreshold signature.
// exists=false jika file tak dapat dibaca (mis. sudah dihapus / path tidak valid).
func fileMatchesWorm(path string) (worm, exists bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, false
	}
	sum := sha256.Sum256(data)
	if strings.EqualFold(hex.EncodeToString(sum[:]), knownHash) {
		return true, true
	}
	return countSignatures(data) >= sigThreshold, true
}

func tagSanitize(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "u"
	}
	return b.String()
}
