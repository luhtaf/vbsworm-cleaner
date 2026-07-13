//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
	for i, u := range entries {
		if !u.IsDir() {
			continue
		}
		hive := filepath.Join(`C:\Users`, u.Name(), "NTUSER.DAT")
		if _, err := os.Stat(hive); err != nil {
			continue
		}
		// Index i menjamin tag unik antar user (tagSanitize saja bisa tabrakan:
		// "john.doe" & "johndoe" -> sama).
		tag := fmt.Sprintf("vbsworm_%d_%s", i, tagSanitize(u.Name()))
		_ = runCmd("reg", "unload", `HKU\`+tag) // buang mount stale dari run sebelumnya (best-effort)
		// Hive user aktif terkunci -> reg load gagal -> dilewati (user aktif sudah via HKCU).
		if err := runCmd("reg", "load", `HKU\`+tag, hive); err != nil {
			continue
		}
		for _, sk := range userRunSubkeys {
			c.scrubRunKey(`HKU\` + tag + `\` + sk)
		}
		// reg query/delete adalah proses terpisah yang sudah exit -> tak ada handle
		// Go ke hive, unload langsung bisa (tanpa trik GC ala .NET).
		if err := runCmd("reg", "unload", `HKU\`+tag); err != nil {
			c.logf("WARN", "Gagal unload hive %s: %v", tag, err)
		}
	}
}

// LIMITASI: output reg.exe memakai console OEM code page. Path Run value yang
// mengandung karakter non-ASCII (username/folder ber-aksen/Cyrillic/CJK) bisa
// ter-mangle saat di-string sebagai UTF-8, sehingga os.Stat gagal dan worm-nya
// hanya dilaporkan (tak dihapus). Fail-safe (tak pernah salah-hapus). Deteksi
// FILE worm tetap akurat karena scan filesystem memakai Windows API (UTF-16).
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
		// Hapus HANYA bila file yang dirujuk benar-benar ada DAN cocok worm.
		// Entri "dangling" (file tak ada) TIDAK dihapus otomatis: ekstraksi path
		// dari command tak-terkutip bisa salah -> risiko hapus autostart sah.
		if fileMatchesWorm(ref) {
			c.deleteRunValue(fullKey, name, ref)
		} else {
			c.variants.Add(1)
			c.logf("VARIANT", "RUN value merujuk script (REVIEW, tak dihapus): [%s] %s = %s", fullKey, name, data)
		}
	}
}

func (c *Cleaner) deleteRunValue(key, name, ref string) {
	if !c.cfg.Remediate {
		c.logf("FOUND", "RUN worm-persistence: [%s] %s -> %s", key, name, ref)
		return
	}
	// Value default butuh /ve, bukan /v "(Default)".
	args := []string{"delete", key, "/v", name, "/f"}
	if strings.EqualFold(name, "(Default)") {
		args = []string{"delete", key, "/ve", "/f"}
	}
	if err := runCmd("reg", args...); err != nil {
		c.errs.Add(1)
		c.logf("ERROR", "Gagal hapus RUN value [%s] %s: %v", key, name, err)
		return
	}
	c.acted.Add(1)
	c.logf("ACTION", "HAPUS RUN value (file worm): [%s] %s", key, name)
}

// fileMatchesWorm: true jika file dirujuk ada, tak terlalu besar, dan cocok
// hash spesimen atau >= sigThreshold signature.
func fileMatchesWorm(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() > maxScanSize {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(data)
	if strings.EqualFold(hex.EncodeToString(sum[:]), knownHash) {
		return true
	}
	return countSignatures(data) >= sigThreshold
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
