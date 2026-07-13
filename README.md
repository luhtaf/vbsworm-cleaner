# vbsworm-cleaner

A fast, concurrent scanner and cleaner for a family of **self-replicating VBScript folder-worms** — the kind that copy themselves into every folder on every drive (local, USB, and mounted cloud drives like Google Drive `G:`), naming each copy after its parent folder (`Startup.vbs`, `NetHood.vbs`, `Sales Report.vbs`, …).

Written in Go: a fan-out scan → channel → fan-in delete pipeline that walks huge directory trees in parallel. Single static binary, zero external dependencies, cross-compiles to Windows from any OS.

> **Safe by default.** With no flags it only *scans and reports* — it changes nothing. You must pass `-remediate` for it to act.

---

## The worm this targets

A tiny (~1.5 KB) VBScript that:

- enumerates every ready drive and recurses into every subfolder,
- drops a verbatim copy of itself as `<ParentFolderName>.vbs` in each folder,
- has **no payload** — no download, no reverse shell, no encryption, no registry persistence. Autostart happens only because the Windows Startup folder is one of the folders it happens to copy into.

It spreads when a user double-clicks one of the scattered `.vbs` files (often mistaking it for a folder), and propagates across machines through shared/synced drives.

**Known specimen (IOC):**

```
SHA256  e488734f31e6647ae4557cf4d752955180cdc28d1883c6d45e5104b6433021f8
```

---

## Detection: three layers

| Layer | Match | Action |
|-------|-------|--------|
| **Exact hash** | SHA256 == known specimen | quarantine (or delete with `-hardDelete`) |
| **Signature** | ≥ 3 invariant code strings (`CopyVirus`, `ScanFolder`, `NamaFolder`, …) | **always quarantined** for analysis — never hard-deleted (could be a weaponized variant) |
| **Name pattern** | file name == parent folder name, but no hash/signature match | **reported only** — a human must read it |

This means a slightly modified variant (changed timestamp, comment, or message text) is still caught by the signature layer even when its hash no longer matches — more reliable than fuzzy hashing for tiny text files.

Both `.vbs` and `.vbe` (encoded VBScript) are scanned.

### Persistence & hardening (Windows, on `-remediate`)

- **Kills** running `wscript.exe` / `cscript.exe`.
- **Disables Windows Script Host** in both the 64-bit and 32-bit (`Wow6432Node`) views with `-disableWSH`, so no `.vbs`/`.vbe` can execute at all.
- **Cleans `Run` / `RunOnce`** autostart entries across HKLM, the active user (HKCU), and **every offline `NTUSER.DAT` hive** — but only removes a value when its referenced script **matches the worm** (hash or signature) or is a dangling `wscript`+`.vbs` entry. Everything else is reported for review, never blindly deleted. Skip with `-skipRunKeys`.

---

## Install / build

Requires Go 1.22+.

```bash
# Native build
go build -o vbsworm-cleaner .

# Cross-compile a Windows .exe from macOS/Linux (pure Go, no cgo)
GOOS=windows GOARCH=amd64 go build -o vbsworm-cleaner.exe .
```

---

## Removal tutorial (step by step)

Run **as Administrator** on Windows.

### Step 1 — Scan first (safe, reports only)

Always scan and read the results before cleaning. This changes nothing:

```
vbsworm-cleaner.exe -allDrives
```

Results print to the console and are written to `C:\VBSWorm_Quarantine\vbsworm_<timestamp>.log`.

### Step 2 — Clean the endpoint

Stop running script hosts, disable Windows Script Host (so every `.vbs` becomes inert at once), and quarantine every worm copy:

```
vbsworm-cleaner.exe -allDrives -remediate -disableWSH -killProcs
```

Include USB drives in the same pass:

```
vbsworm-cleaner.exe -allDrives -remediate -disableWSH -killProcs -IncludeRemovable
```

> `-IncludeRemovable` requires the drive to be listed via `-paths`/`-allDrives`; on Windows all fixed drives are covered by `-allDrives`.

### Step 3 — Clean the shared/synced drive (once, last)

Only **after every endpoint is clean**, from a single machine that has the shared drive mounted:

```
vbsworm-cleaner.exe -paths "G:\Shared drives" -remediate
```

If you clean the shared drive first, still-infected endpoints will re-seed it on the next logon.

### Step 4 — Verify

Re-run the scan (Step 1). A clean environment reports `0` across all three detection layers.

---

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| `-paths` | — | Comma-separated roots, incl. UNC shares, e.g. `"C:\,\\srv\bib,\\srv\fa"` |
| `-allDrives` | false | Scan every existing drive letter `A:`..`Z:` |
| `-remediate` | false | Act. Without it: scan & report only |
| `-hardDelete` | false | Permanently delete (exact-hash matches only) |
| `-disableWSH` | false | Disable Windows Script Host, 64-bit + `Wow6432Node` |
| `-killProcs` | false | `taskkill` wscript.exe / cscript.exe |
| `-skipRunKeys` | false | Skip `Run`/`RunOnce` cleanup across NTUSER hives |
| `-IncludeRemovable` | false | Include USB / removable drives |
| `-scanWorkers` | #CPU | Scanner goroutines (step 1) |
| `-deleteWorkers` | 4 | Deleter goroutines (step 2) |
| `-maxCPU` | -1 | GOMAXPROCS: `-1`=80% cores, `0`=all, `N`=N |
| `-maxRAM` | -1 | Soft RAM cap (MB): `-1`=80% physical, `0`=unlimited, `N`=N |
| `-quarantine` | `C:\VBSWorm_Quarantine` | Quarantine folder |
| `-log` | auto | Log file path |

`Ctrl+C` (SIGINT/SIGTERM) cancels a run gracefully and prints a partial summary.

---

## Architecture

```
[work-queue of folders] --(N scan workers)--> hash + classify each .vbs
                               |
                               v  buffered channel "hits" (streaming)
                    (M delete workers) --> quarantine / delete / report
```

- **Step 1 (fan-out):** a worker pool pulls folders from an unbounded queue; each subfolder is enqueued back, each `.vbs` is hashed and classified. Directory traversal runs in parallel.
- **Step 2 (fan-in):** delete workers act on hits as they arrive, without waiting for the scan to finish.
- Resource knobs bound CPU (`GOMAXPROCS`), memory (`debug.SetMemoryLimit`), and worker counts.

---

## Operational notes

- Disabling WSH also stops **legitimate** VBScript (e.g. management-agent scripts). This is intentional during incident response; whitelist or re-enable selectively once the environment is clean.
- Cleaning a mounted cloud drive from one endpoint syncs to the cloud, but trashed/older versions and the original uploader are only visible to a cloud-workspace administrator.
- Find and wipe the source USB stick, or the worm walks back in through the same door.

---

## Development

```bash
go test -race -cover ./...   # unit tests (table-driven)
go vet ./...
gofmt -l .                   # empty = formatted
```

## License

MIT — see [LICENSE](LICENSE).
