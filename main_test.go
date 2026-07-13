package main

import (
	"bytes"
	"context"
	"log"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBaseNoExt(t *testing.T) {
	tests := []struct {
		name, path, want string
	}{
		{"simple", `C:\a\Startup.vbs`, "Startup"},
		{"spaces", `G:\x\Sales Report - Q1.vbs`, "Sales Report - Q1"},
		{"no ext", `C:\a\file`, "file"},
		{"double dot", `C:\a\1. Roster.vbs`, "1. Roster"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := baseNoExt(tc.path); got != tc.want {
				t.Errorf("baseNoExt(%q) = %q, want %q", tc.path, got, tc.want)
			}
		})
	}
}

func TestCountSignatures(t *testing.T) {
	tests := []struct {
		name string
		body string
		want int
	}{
		{"none", `MsgBox "hello"`, 0},
		{"legit-ish", `Set x = CreateObject("Scripting.FileSystemObject")`, 0},
		{"two", `CopyVirus ScanFolder`, 2},
		{"worm full", `CopyVirus ScanFolder NamaFolder WScript.ScriptFullName Proses Selesai`, 5},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := countSignatures([]byte(tc.body)); got != tc.want {
				t.Errorf("countSignatures(%q) = %d, want %d", tc.body, got, tc.want)
			}
		})
	}
}

func TestIsScriptExt(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"a.vbs", true},
		{"a.VBS", true},
		{"a.vbe", true},
		{"a.VbE", true},
		{"a.js", false},
		{"a.txt", false},
		{"noext", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isScriptExt(tc.name); got != tc.want {
				t.Errorf("isScriptExt(%q) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestSanitize(t *testing.T) {
	got := sanitize(`C:\a b\c.vbs`)
	want := "C__a_b_c.vbs"
	if got != want {
		t.Errorf("sanitize = %q, want %q", got, want)
	}
}

func TestWorkerClamp(t *testing.T) {
	// deleteWorkers/scanWorkers 0 harus di-clamp ke 1 (cegah deadlock).
	c := NewCleaner(Config{ScanWorkers: 0, DeleteWorkers: 0, HitBuffer: 0}, log.New(&bytes.Buffer{}, "", 0))
	if c.cfg.ScanWorkers != 1 || c.cfg.DeleteWorkers != 1 {
		t.Errorf("clamp gagal: scan=%d delete=%d, want 1/1", c.cfg.ScanWorkers, c.cfg.DeleteWorkers)
	}
	if c.cfg.HitBuffer != 1024 {
		t.Errorf("HitBuffer=%d, want 1024", c.cfg.HitBuffer)
	}
}

func TestPathTag(t *testing.T) {
	// Dua path BERBEDA yang sanitize()-nya SAMA harus punya pathTag berbeda,
	// supaya nama karantina tidak saling menimpa.
	a := `C:\Users\A B\x.vbs`
	b := `C:\Users\A\B\x.vbs`
	if sanitize(a) != sanitize(b) {
		t.Fatalf("prasyarat: sanitize harus sama; got %q vs %q", sanitize(a), sanitize(b))
	}
	if pathTag(a) == pathTag(b) {
		t.Errorf("pathTag harus beda utk path beda: %q == %q", pathTag(a), pathTag(b))
	}
	if len(pathTag(a)) != 12 {
		t.Errorf("pathTag len = %d, want 12", len(pathTag(a)))
	}
}

func TestRun_EmptyRoots(t *testing.T) {
	// Regresi: Run() dengan Roots kosong harus selesai, bukan hang selamanya.
	c := NewCleaner(Config{Roots: nil}, log.New(&bytes.Buffer{}, "", 0))
	done := make(chan struct{})
	go func() { c.Run(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run() hang pada Roots kosong")
	}
}

func TestClassify_SizeGuard(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "big.vbs")
	if err := os.WriteFile(p, []byte("CopyVirus ScanFolder NamaFolder"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := NewCleaner(Config{}, log.New(&bytes.Buffer{}, "", 0))
	done := make(chan int, 1)
	go func() {
		n := 0
		for range c.hits {
			n++
		}
		done <- n
	}()
	// Ukuran dilaporkan melebihi cap -> harus dilewati, tak ada hit.
	c.classify(p, dir, maxScanSize+1)
	close(c.hits)
	if n := <-done; n != 0 {
		t.Errorf("file oversize harusnya dilewati, dapat %d hit", n)
	}
}

// TestClassify_EndToEnd menaruh worm asli (via signature) + file sah, memastikan
// hanya worm yang jadi Hit dengan Kind yang benar.
func TestClassify_EndToEnd(t *testing.T) {
	dir := t.TempDir()

	// Folder "Payload" berisi "Payload.vbs" dengan seluruh signature -> kindSig.
	sub := filepath.Join(dir, "Payload")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	wormBody := "CopyVirus\nScanFolder\nNamaFolder\nWScript.ScriptFullName\nProses Selesai\n"
	if err := os.WriteFile(filepath.Join(sub, "Payload.vbs"), []byte(wormBody), 0o644); err != nil {
		t.Fatal(err)
	}
	// File .vbs SAH -> tidak boleh jadi Hit.
	if err := os.WriteFile(filepath.Join(sub, "legit.vbs"), []byte(`MsgBox "hi"`), 0o644); err != nil {
		t.Fatal(err)
	}

	c := NewCleaner(Config{}, log.New(&bytes.Buffer{}, "", 0))

	// Kumpulkan hit tanpa deleter (mode scan): tutup channel sendiri.
	got := map[string]kind{}
	done := make(chan struct{})
	go func() {
		for h := range c.hits {
			got[filepath.Base(h.Path)] = h.Kind
		}
		close(done)
	}()

	c.classify(filepath.Join(sub, "Payload.vbs"), sub, -1)
	c.classify(filepath.Join(sub, "legit.vbs"), sub, -1)
	close(c.hits)
	<-done

	if k, ok := got["Payload.vbs"]; !ok || k != kindSig {
		t.Errorf("Payload.vbs: got (%v,%v), want kindSig", k, ok)
	}
	if _, ok := got["legit.vbs"]; ok {
		t.Errorf("legit.vbs seharusnya TIDAK terdeteksi")
	}
	if c.scanned.Load() != 2 {
		t.Errorf("scanned = %d, want 2", c.scanned.Load())
	}
}
