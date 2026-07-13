// vbsworm-cleaner - self-replicating VBScript folder-worm scanner & cleaner
//
// Cleaner untuk worm VBScript self-replicating jenis "<NamaFolder>.vbs".
// Scanner+cleaner konkuren (fan-out/fan-in), cepat untuk pohon direktori besar.
//
// Arsitektur (fan-out scan -> channel -> fan-in delete):
//
//	[work-queue folder] --(scanWorkers goroutine)--> hash+deteksi tiap .vbs
//	                                  |
//	                                  v  channel "hits" (streaming, bukan array)
//	                     (deleteWorkers goroutine) --> karantina / hapus / lapor
//
//	- Scanner = worker pool: tarik folder dari antrean, enqueue subfolder,
//	  hash tiap .vbs. Paralel per-folder.
//	- Deleter = konsumen paralel: bertindak begitu ada hit, tanpa nunggu scan selesai.
//	- Cancel: SIGINT/SIGTERM (Ctrl+C) menghentikan seluruh worker secara graceful.
//
// Cakupan file: .vbs DAN .vbe (encoded VBScript), di semua drive + path UNC (-paths).
//
// Deteksi 3 lapis:
//  1. Hash SHA256 == spesimen  -> karantina (atau hapus jika -hardDelete).
//  2. >= 3 signature string     -> SELALU dikarantina (mungkin varian, jangan hapus).
//  3. nama == folder induk saja -> hanya dilaporkan, WAJIB dibaca manusia.
//
// Remediasi (Windows, saat -remediate):
//   - kill wscript/cscript, disable WSH 64-bit + Wow6432Node (-disableWSH),
//   - bersihkan Run/RunOnce di HKLM/HKCU + semua NTUSER hive offline: hapus HANYA
//     value yang merujuk file worm (hash/signature) atau dangling wscript+.vbs;
//     sisanya dilaporkan (kecuali -skipRunKeys).
//
// DEFAULT AMAN: tanpa -remediate hanya memindai & melapor (tidak mengubah apa pun).
//
// Build (dari Windows):   go build -o vbsworm-cleaner.exe .
// Build (dari macOS):     GOOS=windows GOARCH=amd64 go build -o vbsworm-cleaner.exe .
//
// Contoh:
//
//	Pindai semua drive fixed (aman):   vbsworm-cleaner.exe -allDrives
//	Remediasi endpoint:                vbsworm-cleaner.exe -allDrives -remediate -disableWSH -killProcs
//	Shared drive (setelah endpoint):   vbsworm-cleaner.exe -paths "G:\Shared drives" -remediate
//	Atur resource:                     vbsworm-cleaner.exe -allDrives -scanWorkers 16 -maxCPU 8 -maxRAM 512
//
// Butuh Go 1.20+ (debug.SetMemoryLimit, atomic.Int64, signal.NotifyContext).
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	knownHash    = "e488734f31e6647ae4557cf4d752955180cdc28d1883c6d45e5104b6433021f8"
	sigThreshold = 3
	maxScanSize  = 8 << 20 // 8 MB: file lebih besar dilewati (worm VBS berukuran ~KB)
)

// signatures = string invarian worm (ala YARA, tanpa dependensi). Menangkap
// varian yang isinya diubah sedikit sehingga hash tak lagi cocok.
var signatures = []string{
	"CopyVirus", "ScanFolder", "NamaFolder", "WScript.ScriptFullName",
	"Proses Selesai", "Jangan Proses Jika Merupakan Root Drive", "Hilangkan Tanda BackSlash",
}

// Hit = satu file .vbs terdeteksi, dikirim dari scanner ke deleter.
type Hit struct {
	Path string
	Hash string
	Kind kind
}

type kind int

const (
	kindHash kind = iota // cocok hash persis spesimen
	kindSig              // cocok >= sigThreshold signature (mungkin varian)
	kindName             // nama == folder induk, tapi hash & signature tak cocok
)

// Config = seluruh parameter run, di-inject ke Cleaner (tanpa global).
type Config struct {
	Roots         []string
	ScanWorkers   int
	DeleteWorkers int
	HitBuffer     int
	Remediate     bool
	HardDelete    bool
	DisableWSH    bool
	KillProcs     bool
	SkipRunKeys   bool
	QuarantineDir string
}

// Cleaner mengeksekusi pipeline scan+remediasi. Tidak ada state global.
type Cleaner struct {
	cfg Config
	log *log.Logger

	hits chan Hit

	scanned  atomic.Int64
	hashHits atomic.Int64
	sigHits  atomic.Int64
	variants atomic.Int64
	acted    atomic.Int64
	errs     atomic.Int64
}

func NewCleaner(cfg Config, logger *log.Logger) *Cleaner {
	if cfg.HitBuffer <= 0 {
		cfg.HitBuffer = 1024
	}
	// Clamp worker >= 1: deleteWorkers=0 akan bikin scanner block saat channel penuh (deadlock).
	if cfg.ScanWorkers < 1 {
		cfg.ScanWorkers = 1
	}
	if cfg.DeleteWorkers < 1 {
		cfg.DeleteWorkers = 1
	}
	return &Cleaner{cfg: cfg, log: logger, hits: make(chan Hit, cfg.HitBuffer)}
}

func (c *Cleaner) logf(level, format string, a ...any) {
	c.log.Printf("[%-7s] %s", level, fmt.Sprintf(format, a...))
}

// Run menjalankan pipeline dan berhenti saat selesai atau ctx dibatalkan.
func (c *Cleaner) Run(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	if c.cfg.Remediate {
		c.preActions()
	}

	start := time.Now()

	// Step 2 (fan-in): pool deleter mengonsumsi hits.
	var dwg sync.WaitGroup
	for i := 0; i < c.cfg.DeleteWorkers; i++ {
		dwg.Add(1)
		go c.deleteLoop(&dwg)
	}

	// Step 1 (fan-out): pool scanner atas work-queue folder.
	q := newWorkQueue()
	for _, r := range c.cfg.Roots {
		q.Add(r)
	}
	if len(c.cfg.Roots) == 0 {
		q.Cancel() // tanpa root, pending tetap 0 -> scanner akan block selamanya di cond.Wait
	}
	// Batalkan antrean saat ctx selesai (Ctrl+C) -> scanner keluar cepat.
	go func() {
		<-ctx.Done()
		q.Cancel()
	}()

	var swg sync.WaitGroup
	for i := 0; i < c.cfg.ScanWorkers; i++ {
		swg.Add(1)
		go c.scanLoop(ctx, q, &swg)
	}

	swg.Wait()    // semua folder selesai (atau dibatalkan)
	close(c.hits) // sender menutup channel; deleter berhenti setelah drain
	dwg.Wait()

	if ctx.Err() != nil {
		c.logf("WARN", "Dibatalkan (signal). Ringkasan sebagian di bawah.")
	}
	c.summary(time.Since(start))
}

// preActions: kill proses, matikan WSH, bersihkan Run key (hanya saat remediate).
func (c *Cleaner) preActions() {
	if c.cfg.KillProcs {
		// Best-effort: taskkill mengembalikan error bila proses tak ada -> diabaikan sengaja.
		_ = runCmd("taskkill", "/F", "/IM", "wscript.exe")
		_ = runCmd("taskkill", "/F", "/IM", "cscript.exe")
		c.logf("ACTION", "Proses wscript.exe/cscript.exe dihentikan (jika ada).")
	}
	if c.cfg.DisableWSH {
		c.disableWSH()
	}
	if !c.cfg.SkipRunKeys {
		c.cleanRunKeys() // no-op di non-Windows (lihat registry_*.go)
	}
}

// disableWSH mematikan Windows Script Host di view 64-bit DAN 32-bit (Wow6432Node),
// karena wscript.exe 32-bit (SysWOW64) membaca key Wow6432Node.
func (c *Cleaner) disableWSH() {
	keys := []string{
		`HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings`,
		`HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows Script Host\Settings`,
	}
	ok := true
	for _, k := range keys {
		if err := runCmd("reg", "add", k, "/v", "Enabled", "/t", "REG_DWORD", "/d", "0", "/f"); err != nil {
			ok = false
			c.errs.Add(1)
			c.logf("ERROR", "Gagal menonaktifkan WSH di %s: %v", k, err)
		}
	}
	if ok {
		c.logf("ACTION", "HARDENING: WSH dinonaktifkan (64-bit + Wow6432Node). Semua .vbs/.vbe tak bisa dieksekusi.")
		c.logf("WARN", "VBScript SAH (mis. ManageEngine) juga berhenti. Whitelist/enable ulang setelah bersih.")
	}
}

// scanLoop = satu goroutine step 1.
func (c *Cleaner) scanLoop(ctx context.Context, q *workQueue, wg *sync.WaitGroup) {
	defer wg.Done()
	for {
		dir, ok := q.Pop()
		if !ok {
			return
		}
		// Hormati pembatalan: hentikan pemrosesan, tetap kurangi pending agar antrean tuntas.
		if ctx.Err() == nil {
			c.processDir(dir, q)
		}
		q.DoneOne()
	}
}

func (c *Cleaner) processDir(dir string, q *workQueue) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		c.errs.Add(1)
		c.logf("ERROR", "Tidak bisa baca folder %s: %v", dir, err)
		return
	}
	for _, e := range entries {
		full := filepath.Join(dir, e.Name())
		if e.Type()&os.ModeSymlink != 0 {
			continue // jangan ikuti junction/symlink -> cegah loop tak hingga (mis. junction AppData)
		}
		if e.IsDir() {
			q.Add(full)
			continue
		}
		if isScriptExt(e.Name()) {
			var size int64 = -1
			if info, err := e.Info(); err == nil {
				size = info.Size()
			}
			c.classify(full, dir, size)
		}
	}
}

// classify baca file sekali, hitung hash + cek signature + pola nama.
// size = ukuran file (-1 bila tak diketahui); file > maxScanSize dilewati.
func (c *Cleaner) classify(path, dir string, size int64) {
	c.scanned.Add(1)
	if size > maxScanSize {
		c.logf("WARN", "Lewati (terlalu besar, %d byte, worm ~KB): %s", size, path)
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		c.errs.Add(1)
		c.logf("ERROR", "Tidak bisa baca file %s: %v", path, err)
		return
	}
	sum := sha256.Sum256(data)
	h := hex.EncodeToString(sum[:])

	switch {
	case strings.EqualFold(h, knownHash):
		c.logf("FOUND", "SPESIMEN COCOK (hash persis): %s", path)
		c.hits <- Hit{Path: path, Hash: h, Kind: kindHash}
	case countSignatures(data) >= sigThreshold:
		c.logf("VARIANT", "COCOK SIGNATURE - dikarantina utk analisis: %s [%s]", path, h)
		c.hits <- Hit{Path: path, Hash: h, Kind: kindSig}
	case strings.EqualFold(baseNoExt(path), lastElem(dir)):
		c.logf("VARIANT", "DUGAAN VARIAN (nama=folder, hash & signature tak cocok -> WAJIB DIBACA): %s [%s]", path, h)
		c.hits <- Hit{Path: path, Hash: h, Kind: kindName}
	}
}

// deleteLoop = step 2: konsumsi hit, bertindak.
func (c *Cleaner) deleteLoop(wg *sync.WaitGroup) {
	defer wg.Done()
	for hit := range c.hits {
		switch hit.Kind {
		case kindHash:
			c.hashHits.Add(1)
			c.act(hit, c.cfg.HardDelete) // hash persis: boleh hard-delete
		case kindSig:
			c.sigHits.Add(1)
			c.act(hit, false) // varian: SELALU karantina
		case kindName:
			c.variants.Add(1) // tak ada tindakan otomatis; sudah dilog
		}
	}
}

func (c *Cleaner) act(hit Hit, allowDelete bool) {
	if !c.cfg.Remediate {
		return
	}
	clearAttrs(hit.Path)
	if allowDelete {
		if err := os.Remove(hit.Path); err != nil {
			c.errs.Add(1)
			c.logf("ERROR", "Gagal hapus %s: %v", hit.Path, err)
			return
		}
		c.acted.Add(1)
		c.logf("ACTION", "DIHAPUS (hash persis): %s", hit.Path)
		return
	}
	if err := os.MkdirAll(c.cfg.QuarantineDir, 0o755); err != nil {
		c.errs.Add(1)
		c.logf("ERROR", "Gagal buat folder karantina: %v", err)
		return
	}
	dest := filepath.Join(c.cfg.QuarantineDir, sanitize(hit.Path)+"."+pathTag(hit.Path)+".quarantine")
	if err := moveFile(hit.Path, dest); err != nil {
		c.errs.Add(1)
		c.logf("ERROR", "Gagal karantina %s: %v", hit.Path, err)
		return
	}
	c.acted.Add(1)
	c.logf("ACTION", "DIKARANTINA (%s) -> %s", hit.Kind, dest)
}

func (c *Cleaner) summary(dur time.Duration) {
	disp := "hanya dilaporkan (mode pindai)"
	if c.cfg.Remediate {
		disp = "dikarantina"
		if c.cfg.HardDelete {
			disp = "dihapus / dikarantina"
		}
	}
	c.logf("INFO", "================ RINGKASAN ================")
	c.logf("INFO", "Waktu                      : %s", dur.Round(time.Millisecond))
	c.logf("INFO", "Total .vbs dipindai        : %d", c.scanned.Load())
	c.logf("INFO", "Cocok HASH persis          : %d  (%s)", c.hashHits.Load(), disp)
	c.logf("INFO", "Cocok SIGNATURE (varian)   : %d  (selalu dikarantina utk analisis)", c.sigHits.Load())
	c.logf("INFO", "Dugaan varian nama-folder  : %d  (WAJIB dibaca manusia)", c.variants.Load())
	c.logf("INFO", "Tindakan dijalankan        : %d", c.acted.Load())
	c.logf("INFO", "Error                      : %d", c.errs.Load())
	c.logf("INFO", "=== Selesai ===")
}

func (k kind) String() string {
	switch k {
	case kindHash:
		return "hash"
	case kindSig:
		return "signature"
	default:
		return "namepattern"
	}
}

func main() {
	var (
		pathsCSV       = flag.String("paths", "", "Daftar root dipisah koma, mis. \"C:\\,D:\\\"")
		allDrives      = flag.Bool("allDrives", false, "Pindai semua huruf drive A:..Z: yang ada")
		scanWorkers    = flag.Int("scanWorkers", runtime.NumCPU(), "Jumlah goroutine pemindai (step 1)")
		deleteWorkersN = flag.Int("deleteWorkers", 4, "Jumlah goroutine penghapus (step 2)")
		maxCPU         = flag.Int("maxCPU", -1, "Core (GOMAXPROCS): -1=80% (default), 0=semua, N=jumlah")
		maxRAMmb       = flag.Int("maxRAM", -1, "Soft cap RAM MB: -1=80% total fisik (default), 0=tanpa batas, N=MB")
		hitBuffer      = flag.Int("hitBuffer", 1024, "Ukuran buffer channel hit (fan-in)")
		remediate      = flag.Bool("remediate", false, "Lakukan tindakan. Tanpa ini: hanya pindai & lapor")
		hardDelete     = flag.Bool("hardDelete", false, "Hapus permanen (hanya untuk cocokan hash persis)")
		disableWSH     = flag.Bool("disableWSH", false, "Nonaktifkan Windows Script Host 64-bit + Wow6432Node (reg Enabled=0)")
		killProcs      = flag.Bool("killProcs", false, "taskkill wscript.exe / cscript.exe")
		skipRunKeys    = flag.Bool("skipRunKeys", false, "Lewati pembersihan Run/RunOnce di semua NTUSER hive")
		quarDir        = flag.String("quarantine", `C:\VBSWorm_Quarantine`, "Folder karantina")
		logPath        = flag.String("log", "", "File log (default: <quarantine>\\vbsworm_<ts>.log)")
	)
	flag.Parse()

	cpuUse := resolveCPU(*maxCPU)
	if cpuUse > 0 {
		runtime.GOMAXPROCS(cpuUse)
	}
	ramMB := resolveRAM(*maxRAMmb)
	if ramMB > 0 {
		debug.SetMemoryLimit(int64(ramMB) << 20)
	}

	if *logPath == "" {
		*logPath = filepath.Join(*quarDir, "vbsworm_"+time.Now().Format("20060102_150405")+".log")
	}
	logger, closeLog := newLogger(*logPath)
	defer closeLog()

	roots := buildRoots(*pathsCSV, *allDrives)
	if len(roots) == 0 {
		logger.Printf("[%-7s] %s", "ERROR", "Tidak ada path untuk dipindai. Pakai -paths atau -allDrives.")
		os.Exit(1)
	}

	cfg := Config{
		Roots:         roots,
		ScanWorkers:   *scanWorkers,
		DeleteWorkers: *deleteWorkersN,
		HitBuffer:     *hitBuffer,
		Remediate:     *remediate,
		HardDelete:    *hardDelete,
		DisableWSH:    *disableWSH,
		KillProcs:     *killProcs,
		SkipRunKeys:   *skipRunKeys,
		QuarantineDir: *quarDir,
	}

	c := NewCleaner(cfg, logger)
	c.logf("INFO", "=== VBS Folder-Worm Cleaner (Go) | host=%s | remediate=%v ===", hostname(), cfg.Remediate)
	if !cfg.Remediate {
		c.logf("WARN", "MODE PINDAI: hanya melapor, TIDAK ada perubahan. Tambahkan -remediate untuk membersihkan.")
	}
	ramDisp := "tanpa batas"
	if ramMB > 0 {
		ramDisp = fmt.Sprintf("%dMB", ramMB)
	}
	c.logf("INFO", "Scope: %s | scanWorkers=%d deleteWorkers=%d GOMAXPROCS=%d/%d RAM=%s | log=%s",
		strings.Join(roots, " ; "), cfg.ScanWorkers, cfg.DeleteWorkers, cpuUseDisplay(cpuUse), runtime.NumCPU(), ramDisp, *logPath)

	// Cancel graceful pada Ctrl+C / SIGTERM.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	c.Run(ctx)
}

// ---- Resolusi resource ----

func resolveCPU(flagVal int) int {
	if flagVal >= 0 {
		return flagVal // 0 = semua (tak set GOMAXPROCS), N = N
	}
	n := runtime.NumCPU() * 8 / 10 // -1 = 80%
	if n < 1 {
		n = 1
	}
	return n
}

func cpuUseDisplay(cpuUse int) int {
	if cpuUse == 0 {
		return runtime.NumCPU()
	}
	return cpuUse
}

func resolveRAM(flagMB int) int {
	if flagMB >= 0 {
		return flagMB // 0 = tanpa batas, N = N MB
	}
	tot := totalRAMBytes() // -1 = 80% total fisik
	if tot == 0 {
		return 0 // tak terdeteksi -> tanpa batas
	}
	return int(tot >> 20 * 8 / 10)
}

// ---- Work-queue folder tak terbatas (mutex + cond). Aman untuk pohon besar,
// tanpa ledakan goroutine dan tanpa deadlock. ----

type workQueue struct {
	mu      sync.Mutex
	cond    *sync.Cond
	items   []string
	pending int
	done    bool
}

func newWorkQueue() *workQueue {
	q := &workQueue{}
	q.cond = sync.NewCond(&q.mu)
	return q
}

func (q *workQueue) Add(dir string) {
	q.mu.Lock()
	if !q.done {
		q.items = append(q.items, dir)
		q.pending++
		q.cond.Signal()
	}
	q.mu.Unlock()
}

// Pop mengambil satu folder; false jika antrean tuntas atau dibatalkan.
func (q *workQueue) Pop() (string, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.items) == 0 && !q.done {
		q.cond.Wait()
	}
	if len(q.items) == 0 {
		return "", false
	}
	d := q.items[len(q.items)-1]
	q.items = q.items[:len(q.items)-1]
	return d, true
}

// DoneOne dipanggil setelah SATU folder selesai. Saat pending == 0, worker berhenti.
func (q *workQueue) DoneOne() {
	q.mu.Lock()
	q.pending--
	if q.pending == 0 {
		q.done = true
		q.cond.Broadcast()
	}
	q.mu.Unlock()
}

// Cancel memaksa antrean berhenti (dipakai saat pembatalan konteks).
func (q *workQueue) Cancel() {
	q.mu.Lock()
	q.done = true
	q.cond.Broadcast()
	q.mu.Unlock()
}

// ---- Util murni ----

// sigBytes = signatures dalam bentuk []byte (precompute sekali) agar bytes.Contains
// tak perlu menyalin seluruh isi file ke string tiap pemanggilan.
var sigBytes = func() [][]byte {
	b := make([][]byte, len(signatures))
	for i, s := range signatures {
		b[i] = []byte(s)
	}
	return b
}()

func countSignatures(data []byte) int {
	n := 0
	for _, s := range sigBytes {
		if bytes.Contains(data, s) {
			n++
		}
	}
	return n
}

// pathTag = 12 hex pertama dari sha256(PATH). Uniquifier deterministik PER PATH,
// jadi dua path berbeda yang sanitize()-nya kebetulan sama tetap punya nama
// karantina berbeda. (Memakai hash isi file tidak cukup: untuk cocokan hash
// persis, hash isi selalu = knownHash sehingga suffix jadi konstan.)
func pathTag(path string) string {
	sum := sha256.Sum256([]byte(path))
	return hex.EncodeToString(sum[:])[:12]
}

// lastElem mengembalikan elemen terakhir path, memecah pada '/' MAUPUN '\',
// agar deterministik lintas-OS (path Windows tetap benar saat dites di Linux/macOS).
func lastElem(path string) string {
	if i := strings.LastIndexAny(path, `/\`); i >= 0 {
		return path[i+1:]
	}
	return path
}

func baseNoExt(path string) string {
	b := lastElem(path)
	return strings.TrimSuffix(b, filepath.Ext(b))
}

// isScriptExt: file yang disapu = .vbs (VBScript) atau .vbe (encoded VBScript).
func isScriptExt(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".vbs", ".vbe":
		return true
	default:
		return false
	}
}

func buildRoots(csv string, all bool) []string {
	var roots []string
	seen := map[string]bool{}
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || seen[strings.ToLower(p)] {
			return
		}
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			roots = append(roots, p)
			seen[strings.ToLower(p)] = true
		}
	}
	if all {
		for ch := 'A'; ch <= 'Z'; ch++ {
			add(string(ch) + `:\`)
		}
	}
	for _, p := range strings.Split(csv, ",") {
		add(p)
	}
	return roots
}

// moveFile: coba os.Rename; jika beda volume (USB/G: -> C:), fallback copy+remove.
// Menutup handle dan membuang file tujuan parsial bila gagal.
func moveFile(src, dst string) (err error) {
	if err = os.Rename(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("buka sumber: %w", err)
	}
	defer in.Close()

	out, err := os.Create(dst)
	if err != nil {
		return fmt.Errorf("buat tujuan: %w", err)
	}
	defer func() {
		if cerr := out.Close(); cerr != nil && err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(dst) // buang tujuan parsial jika ada kegagalan
		}
	}()

	if _, err = io.Copy(out, in); err != nil {
		return fmt.Errorf("salin: %w", err)
	}
	if err = os.Remove(src); err != nil {
		return fmt.Errorf("hapus sumber: %w", err)
	}
	return nil
}

// clearAttrs buang read-only/hidden/system agar file bisa dipindah/dihapus.
// Memanggil attrib.exe LANGSUNG (bukan lewat `cmd /c`): path bisa mengandung
// nama folder yang dikontrol attacker (worm dinamai sesuai folder), dan metachar
// cmd (& | < > ^) pada path tanpa spasi akan dieksekusi oleh cmd.exe -> RCE.
// attrib.exe menerima path sebagai satu argumen, tanpa parsing shell.
func clearAttrs(path string) {
	_ = os.Chmod(path, 0o666)                    // best-effort
	_ = runCmd("attrib", "-r", "-s", "-h", path) // best-effort (Windows), tanpa cmd.exe
}

func sanitize(p string) string {
	return strings.NewReplacer(`:`, "_", `\`, "_", `/`, "_", ` `, "_").Replace(p)
}

func runCmd(name string, args ...string) error {
	return exec.Command(name, args...).Run()
}

func hostname() string {
	if h, err := os.Hostname(); err == nil {
		return h
	}
	return "unknown"
}

// newLogger menulis ke stdout + file. Mengembalikan closer untuk file.
func newLogger(path string) (*log.Logger, func()) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "peringatan: gagal buat folder log:", err)
	}
	f, err := os.Create(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "peringatan: gagal buat file log, hanya ke stdout:", err)
		return log.New(os.Stdout, "", log.LstdFlags), func() {}
	}
	return log.New(io.MultiWriter(os.Stdout, f), "", log.LstdFlags), func() { _ = f.Close() }
}
