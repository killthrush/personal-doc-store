# Personal Document Store: Design Plan

Reconstructed 2026-12-05 from two surviving prompts (original session transcript lost) plus new decisions. Status: draft, nothing built.

## REVISION 2 (2026-12-05): local-first, SpiderOak backup, no S3 for now
Supersedes the S3 / DynamoDB / packing parts below. Classification, binary analysis, and dedupe-by-SHA-256 sections still apply.

### New constraints
- The physical 4TB drive is reorganized **in place** (little or no spare capacity to copy the whole thing).
- SpiderOak is the backup and must converge to the new layout bit by bit while the drive is being changed.
- No S3 (maintenance/retrieval cost). Keep a storage-backend abstraction so S3 can be added later.

### Design changes
- **Catalog = local SQLite** (one file) instead of DynamoDB. Stored in the store root *and* exported to JSONL snapshots (human-readable) inside the backed-up tree, so SpiderOak always has a current copy.
- **Store layout = content-addressed on the same volume**: `store/ab/cd/<sha256>.<ext>`. Ingest is a *move* (same-volume rename: atomic, zero extra space), never a copy. Friendly views (by tag/date/original path) are generated later, not part of the source of truth.
- **No packing of small files.** It was an S3 cost fix; locally it hurts browsing and partial restore. Revisit only if S3 returns.
- **Filesystem matters**: hardlinks/symlinks and long paths depend on NTFS/APFS/ext4 vs exFAT. Check before choosing "views" strategy.

### Batch lifecycle (nothing is deleted until backup is proven)
1. **Baseline**: before touching anything, confirm SpiderOak has a complete backup of the *current* state and do a sample restore test.
2. **Select batch**: a directory or size-capped slice (e.g. 50-200 GB) of the old tree.
3. **Hash + dedupe**: SHA-256 each file; look up in catalog.
4. **Commit**: new blobs are moved into `store/`; every file (new or duplicate) gets a `location` row (original path, mtime, source machine). Duplicates are moved to a `quarantine/` folder **outside the backed-up paths**, not deleted.
5. **Wait for backup**: SpiderOak uploads the new store paths. Batch moves to `backup-pending`.
6. **Verify**: catalog snapshot + store contents confirmed backed up (see below). Only then is `quarantine/` for that batch purged and the batch marked `done`.
7. Repeat. A batch left in any intermediate state is resumable; a crash never loses the only copy.

Invariant: *a source copy may be removed only if its hash exists in the local store AND that store file is confirmed in the backup.*

### SpiderOak interaction (verify these assumptions before relying on them)
- Treat SpiderOak as a black box with no trustworthy "is file X backed up" API. "Confirmed in backup" should come from checking its client status plus **periodic restore-and-hash sampling** (restore N random blobs, compare to catalog SHA-256) and a restore of the catalog snapshot.
- Moves/renames likely look like delete + new file to the client. Block-level dedupe within an account *may* avoid re-uploading bytes, but the delete side keeps history that counts against quota until purged. Check: retention/purge settings for deleted items, quota headroom, and whether a content-addressed layout (fewer renames after the initial move) reduces churn. That is a reason to settle the layout once and not reshuffle it later.
- Back up only `store/` and the catalog; exclude `quarantine/`, temp, and unprocessed staging so SpiderOak doesn't upload stuff about to be removed. Old unprocessed tree stays backed up until its batch is done.
- Keep ingest batches small enough that SpiderOak can keep up; batch size is throttled by backup upload speed, not disk speed.

### Open questions for revision 2
- Drive filesystem, OS, and how full is it (free space = max batch + quarantine size)?
- SpiderOak plan quota and current usage; retention setting for deleted files.
- Is one backup enough? Recommend a second copy (another drive, or periodic rsync) at least while the reorganization is in flight, since the 4TB drive plus SpiderOak are otherwise the only two copies.

## REVISION 3 (2026-12-05): Postgres catalog, multi-machine agents, cloud sources
Supersedes "Catalog = local SQLite" in Revision 2. Everything else in Revision 2 stands.

### Catalog: Postgres on the home server
- Multiple machines index concurrently, so use Postgres (SQLite over a network share is unsafe). `INSERT ... ON CONFLICT (sha256) DO NOTHING` makes concurrent dedupe race-free.
- LAN-only bind, TLS, one DB role per machine (insert/update on its own locations; no delete rights).
- Backup: scheduled `pg_dump` (plus JSONL export) into the SpiderOak-backed tree. Never back up the live data directory.
- Server must be reliably on. Agents therefore **work offline**: each agent writes a batch manifest (local SQLite or JSONL), then uploads it idempotently when the server is reachable.

### Agents (one per machine)
- Hash files **where they live**; send only metadata (hash, size, mtime, path, machine) to the catalog. Bytes move only when a blob is new.
- Same volume as the store: rename. Different volume/machine: copy (SMB/rsync/ssh), verify SHA-256 at the destination, *then* record `in_store`.
- Each agent has a local inbox directory, as originally specified.

### "Safe to delete": an explicit per-location state machine
`seen -> hashed -> in_store (verified) -> backed_up (verified) -> delete_eligible -> deleted`
- `delete_eligible` is a Postgres view: blob verified in store AND blob confirmed in backup AND location row matches.
- The delete tool **re-stats and re-hashes the file immediately before deleting** (file may have changed since indexing) and refuses on any mismatch. It runs on the owning machine, defaults to dry-run, and moves to `quarantine/` first when the source is local.
- Query surface: "what is indexed", "what is safe to delete on machine X", "what is NOT yet backed up" are plain SQL/CLI reports.

### Cloud sources: iCloud and Google Drive
These are *locations* of type `remote`, with their own gotchas (verify each before building):
- **Deleting at the source is different from deleting a local file**: in a synced folder, deleting the local copy deletes it from the cloud and from every other device (recovery window only). So `delete_eligible` for cloud locations requires the same in_store + backed_up proof, and deletion is an explicit separate step (never a side effect of local cleanup).
- **Google Drive**: use `rclone` (API access, no sync client). Drive reports MD5 for ordinary files, which allows pre-download dedupe and post-download verification. Google Docs/Sheets/Slides are not real files: export (docx/xlsx/pdf) and record `exported_from` so the hash is of the export, not a stable original. Handle shared-with-me, trash, and shortcuts explicitly. Google Takeout is a fallback for bulk.
- **iCloud Drive**: files may be undownloaded placeholders ("optimized storage"); force download before hashing (macOS `brctl download`, or turn off optimization). Treat as a Mac-side agent source.
- **iCloud Photos**: lives in the Photos library database, not as plain files. Export originals (e.g. `osxphotos` or Photos export) with metadata; keep edited vs original and Live Photo pairs together. Likely its own phase.
- Credentials for these live only on the agent machine, in the OS keychain; never in the catalog.
- The data is already with those providers, but classification of it remains local-only per the privacy rule.

### Updated build order
1. Postgres schema + agent CLI (hash, manifest, upload idempotently, copy-verify-record).
2. `delete_eligible` view + dry-run delete tool, tested against throwaway data.
3. Batch lifecycle from Revision 2 on the 4TB drive.
4. Google Drive via rclone, then iCloud Drive, then iCloud Photos.
5. Non-AI classification and binary analysis, then Ollama tier.

## REVISION 4 (2026-12-05): batch pipeline: agents index, server collects/tags, batch lands on the big drive
Refines Revisions 2-3. Where they conflict (e.g. agents copying straight into the store), this wins.

### Roles
- **Agents** (each machine): scan and hash in place, report metadata. Never modify or delete sources until the server says `delete_eligible`. When asked, upload specific blobs.
- **Server**: owns the catalog, picks batches, collects bytes into staging, classifies/tags, lands the batch on the 4TB drive, tracks backup status.
- **4TB drive**: the store. SpiderOak backs up the store + catalog snapshots only.

### Pipeline (batch ~100 GB of *unique, not-yet-stored* bytes)
1. **scan** (whole machine, any time, metadata only): hashes + locations into Postgres. Cheap, gives global dedupe stats and sizes everything before any bytes move.
2. **plan**: server selects up to ~100 GB of blobs not yet in the store (dedupe already applied, so duplicates never travel).
3. **collect**: agents poll the server for "upload these hashes" jobs and push to **staging**; server verifies SHA-256 on arrival. Pull-by-polling tolerates laptops that sleep. Cloud sources (rclone, iCloud export) are collected by the server directly.
4. **classify/tag**: Ollama and rules from the earlier sections run against staging (local only), producing tags, sensitivity, binary verdicts.
5. **land**: staged blobs move into `store/`, are re-verified, catalog marked `in_store`.
6. **back up**: SpiderOak uploads the new store paths; verification via the sampling-restore check; marked `backed_up`.
7. **eligible**: `delete_eligible` per location becomes true. Deletion remains a separate, dry-run-first, re-hash-before-delete action.
Sources are untouched until step 7, so any failure up to then is harmless.

### Two flows (the in-place constraint)
- **Files already on the 4TB drive**: hashed in place, then *renamed* into `store/` (same volume, zero extra space). No staging.
- **Files from other machines/cloud**: copied (staging, then landed). This *grows* the drive by the batch's unique bytes. Need: free space on the 4TB >= batch size + headroom. Reclaiming the drive's own duplicates first (flow 1) creates the room for flow 2.
- Staging lives on a server disk with >= ~100 GB free. If staging is on the 4TB drive itself, landing is a rename but staging space competes with store space.

### Layout stability (avoid SpiderOak churn)
Classification may change over time, but renames after landing = delete+reupload risk in the backup. So:
- Path depends only on deterministic facts: `store/<kind>/<ab>/<sha256>.<ext>`, `kind` from magic type (documents, images, video, audio, binaries, archives, other). Fixed at landing, never changed.
- Fine-grained tags, titles, sensitivity, binary verdicts live only in Postgres, never in paths. "Organized views" are generated queries/exports, not moves.

### Throughput and backpressure
- The bottleneck is likely SpiderOak upload, not disk or Ollama. 100 GB at 10 MB/s uploads in ~3 h; at 2 MB/s, ~14 h; slower links mean days. Measure real upload speed before fixing batch size.
- Stages overlap (batch N backing up while N+1 collects/classifies), with a cap on landed-but-not-backed-up bytes so the server doesn't outrun the backup.
- Ollama on 100 GB of mixed files may be slower than transfer; it only processes unique blobs and only excerpts, and tier-1 deterministic checks handle most binaries.

### Batch/location states (catalog)
location: `seen -> hashed -> planned -> collected -> classified -> landed -> backed_up -> delete_eligible -> deleted`
blob and batch rows carry the same milestones with timestamps, so "where is everything" is one query.

### Open questions
- Where does staging live, and how much free space does it have?
- Free space on the 4TB drive now (determines flow-2 capacity)?
- Real SpiderOak upload throughput (sets batch size).
- Is a coarse fixed `kind` directory acceptable, or do you want a flat `store/ab/cd/` layout with no kinds at all?

## REVISION 5 (2026-12-05): catalog-centric: search, browse, retrieve (for non-technical users too)
Decision: the Postgres catalog is the primary interface; the archive stays hash-named and opaque. Discoverability comes from a good search/browse/retrieve layer, not from the filenames. Supersedes the "readable filename slug / viewer / sidecar" ideas (slug remains an optional cheap extra).

### User stories driving this
- Spouse: "browse all the PA school textbooks I downloaded and grab them."
- Owner: "find that artwork" / "find that song."
- Both: find by fuzzy description, browse by familiar structure, get the file with its **original name**.

### Retrieval ("get")
- `get` copies a blob out of the store to a chosen folder/download, **restoring an original filename** (a blob may have several; show all, default to the most common). The hash-named file in the store is never modified.
- Availability is explicit per blob: `on drive` (online) vs `backup only` (drive offline/unplugged -> show hash + store path + "restore from SpiderOak" instructions; verify the hash after restoring).
- Preview in place: thumbnails for images/PDF first pages, in-browser audio/video playback. Thumbnails/derivatives live on the server disk (regenerable), **not** in the backed-up store.

### Ways to find things
1. **Keyword/full-text search** (Postgres FTS): filenames, all original paths, tags, document titles/authors, extracted-text excerpts. Facets: kind, tag, date range, source machine/cloud, size.
2. **Browse by original folder**: a tree built from `location` rows, so familiar structure ("Downloads/PA School/...") survives even though stored names don't. Likely the most intuitive view for non-technical use.
3. **Browse by tag / collection**: user-curated collections ("PA school textbooks") plus auto-suggested ones from classification; collections are rows in Postgres, free to reorganize.
4. **Type-aware metadata**: PDFs (title/author/pages), audio (ID3: artist/album/title via `mutagen`), images (EXIF date/camera, dimensions). Songs and artwork become browsable by artist/album/date.
5. **Semantic search (later)**: local embeddings via Ollama + `pgvector`, so "watercolor landscape" or "textbook about pharmacology" works. Optional local vision captioning for images (heavier; opt-in).

### Interfaces
- **CLI first**: `docstore find "pa textbook"`, `docstore get <id> --to ~/Desktop`, `docstore status` (indexed / backed up / safe-to-delete reports).
- **Small web app on the LAN** (e.g. FastAPI + HTMX over Postgres): search box, facets, folder tree, collections, preview, download/export. Read-only accounts for family; only the owner sees delete/eligibility tooling.
- **Sensitivity**: items flagged `sensitive` are hidden from shared accounts and from search results unless the viewer has access.

### Catalog protection (it is now the single point of failure)
- Scheduled `pg_dump` + JSONL export + per-batch manifest CSVs into the SpiderOak-backed tree (already planned; manifests are the cheap human-readable insurance).
- Retain several dated dumps, not just the latest. **Restore drill**: periodically restore the dump into a scratch Postgres and run `find` + `get` against a restored sample; the catalog is useless if it can't be restored.
- Document schema + layout rules in a README in the store root.

### Build order change
Insert after the batch pipeline works end to end: (a) CLI `find`/`get`, (b) metadata extraction (PDF/audio/image), (c) web app, (d) collections, (e) semantic search. Classification output must feed search fields from the start.

## REVISION 6 (2026-12-05): decisions, `kind` rules, destinations/publishing
Staging and Postgres/web app: this computer. Drive copy is a manual checkpoint step (see Revision 4 staging layout).

### Decisions
- **Keep `<kind>/`**, with rules that make a wrong guess harmless (below).
- **Drive space**: >= 1 TB free, ample for cross-machine batches. Still track free space; pause landing if headroom drops under ~200 GB.
- **Backup upload speed is not a constraint.** Drop the throughput/backpressure tuning from Revision 4; pace is set by the manual checkpoints. `backed_up` verification (restore-sampling) still applies before anything becomes `delete_eligible`.

### `kind` must not be able to be "wrong" in any way that matters
Zero misclassification can't be promised, so make errors cosmetic and rare:
- `kind` is **only** a folder name. No logic, search, tag, or delete decision reads it; the real classification lives in Postgres and can be corrected freely.
- Tiny closed set: `documents, images, video, audio, binaries, archives, other`.
- Deterministic mapping from the libmagic MIME type via a fixed, versioned table; stored in the README and in the catalog (`kind_rules_version`).
- Conservative: anything ambiguous, unknown, or container-ish (generic zip, OLE, `application/octet-stream`) goes to `other`, not a best guess. Specific OOXML/ODF/PDF/EPUB map to `documents`; executables/installers/disk images to `binaries`.
- Never re-kinded after landing (moving = backup churn). If the rules improve, only new files use them.
- Fallback if this still feels risky: flat `store/<ab>/<sha256>.<ext>`; costs only browsability of the raw drive and per-folder backup rules.

### Destinations (publications): extra copies for easy browsing, e.g. Google Photos
Some files will also be pushed to external services. Model as `publication(blob, destination, remote_id, state, published_at)`.
- **The archive stays the source of truth.** Destinations are derived, disposable copies. A publication is never proof for `in_store` or `backed_up`, and never makes a source `delete_eligible`.
- **Privacy gate**: publishing sends content to a third party, so it is explicit opt-in per collection/tag/destination, and blobs with `sensitivity` set are blocked at the publisher regardless. Dry-run first, showing exactly what would be sent.
- **Pluggable publishers**: `docstore publish --collection "..." --to gphotos`. Others later (e.g. a music folder for a media server).
- **Google Photos caveats (verify current API terms before building)**: its API has been restricted so apps can generally only manage items they uploaded themselves, not read/organize the whole library; photos/video only; no folders (albums only); the "storage saver" setting may recompress uploads.
- **Re-ingest loop**: if Google Photos is ever scanned as a *source*, recompressed copies would hash differently and enter the archive as "new" blobs. Mark the destination as `derived` and exclude publications from ingest sources (or match by recorded remote_id).
- Browse need can partly be met by the web app's thumbnails/gallery view, so publishing may be unnecessary for some collections.

### Open questions (remaining)
- Which collections go to Google Photos, and is a lower-quality copy acceptable there?
- Where Postgres data directory lives (internal disk vs the 4TB drive), and its own backup schedule.
- Windows/macOS/Linux mix for agents.

## REVISION 7 (2026-12-05): Google Photos policy, Postgres-in-Docker, platforms, phones
Server host = this Mac (staging + Postgres + web app). Agents: Windows and macOS first, Linux later.

### Google Photos publishing (photos only, original resolution, user-filtered)
- **Scope**: still images only at first (no video); each published item is the original file bytes, so EXIF must survive.
- **Quota/cost (verify)**: originals count against the Google account's storage quota. Check quota headroom before large publishes; "original quality" may depend on account settings and API behavior, so test with a small batch and compare byte-for-byte/EXIF on the result.
- **Opt-in allowlist + exclusion filters + review**: publish only collections/tags the user selects, then apply excludes: `sensitivity` set, tag/path exclusions, screenshots, photographed documents/IDs/receipts (local vision/Ollama or EXIF heuristics flag these; excluded by default), and optionally "taken near home" by GPS. A dry-run manifest with a thumbnail contact sheet is reviewed before anything is sent.
- **Metadata matters**: Google Photos sorts by embedded EXIF (DateTimeOriginal, GPS, orientation, offset). Files lacking EXIF (screenshots, scans, messaging apps, edited exports) would be dated at upload. For those, build a *derived publish copy* with dates written via exiftool, from the catalog/Takeout sidecar JSON (`photoTakenTime`), never altering the archived original. Option to strip GPS from the published copy.
- **Bookkeeping**: record `publication` per blob (remote_id, destination, derived-copy hash if any, excluded-reason if skipped) so publishing is idempotent and re-runs don't duplicate. Collections map to albums where the API allows.
- **Append-only**: assume the API can't delete or edit published items; unpublishing is manual in Google Photos. This is another reason for the review gate.
- HEIC/Live Photo pairs: keep pairs together, test how Google Photos treats them.

### Postgres on a Docker volume
- Catalog is the single point of failure, so "design backup later" must still include an **interim minimum before any batch lands**: scheduled `pg_dump` into a bind-mounted host folder (outside the Docker VM) plus one tested restore into a scratch container.
- Docker Desktop (Mac/Windows) keeps named volumes inside its VM disk image; a Docker reset/uninstall/`prune --volumes` deletes them. Consider a bind mount to a normal host folder instead.
- Pin the Postgres major version in the compose file (major upgrades need dump/restore); `restart: unless-stopped`; publish the port to the LAN only, with TLS and per-machine roles.
- The Mac hosting the catalog must stay awake (energy settings / `caffeinate`); agents queue offline anyway.

### Cross-platform correctness (Windows + macOS + Linux)
- Store original paths as raw bytes plus an NFC-normalized text form (macOS may present NFD; Windows/Linux differ). Record case-sensitivity of the source volume.
- Windows quirks: reserved names (`CON`, `NUL`), trailing dots/spaces, 260-char paths (use `\\?\` long paths in the agent), NTFS alternate streams ignored but logged. Hash-named store paths sidestep most of these on the drive.
- Timestamps: store mtime in UTC with source precision; do not use mtime as identity.
- **Drive attachment (open)**: macOS cannot write NTFS natively. Flow 1 (in-place rename) must run on a machine that mounts the 4TB drive read-write. Filesystem choice for the drive is therefore a gating decision (NTFS/exFAT/APFS/ext4); exFAT is cross-platform but lacks journaling and links.

### Phones (later, harvested through the Macs)
- Treat a phone as a source `machine` (device id) via a Mac-side adapter: iPhone through Photos/iCloud original export or Image Capture; Android through `adb`/file transfer.
- Prefer **originals**: iPhone local copies may be optimized thumbnails when iCloud Photos is on. Harvest originals from the iCloud export, not the optimized local copy.
- The same photo will arrive via phone, iCloud, and Google; content-hash dedupe collapses identical originals, and differing derived copies are kept as separate blobs with their `location` provenance (consider linking them as "variants of").

### Remaining open questions
- Which Mac or Windows machine physically mounts the 4TB drive, and what is its filesystem?
- Docker volume vs bind mount for the Postgres data, and where the interim dumps go.

## REVISION 8 (2026-12-05): the 4TB drive is (probably) FAT32; Postgres storage
The drive is attached to a Windows machine. User believes it is FAT32 (unverified).

### Step 0: verify the filesystem
Windows PowerShell: `Get-Volume -DriveLetter <X> | Select FileSystem, Size, SizeRemaining` (or `fsutil fsinfo volumeinfo <X>:`). Windows' own formatter refuses FAT32 above 32 GB, so a 4TB FAT32 volume means a third-party format, or it is actually exFAT/NTFS. Everything below depends on the answer.

### If it is FAT32: what that breaks
- **4 GB max file size**: any larger file (ISOs, big installers, archives, video) from another machine or cloud can't be stored. Existing files on the drive are all < 4 GB by definition.
- **No journaling**: an unclean unplug or crash can corrupt the filesystem. Catalog + backup protect the data, but the drive itself is fragile.
- **Large clusters** (likely 32-64 KB at this size): every small file wastes up to a cluster. Millions of small files can waste tens of GB.
- ~65k entries per directory (fewer with long names): use two-level sharding `store/<kind>/<ab>/<cd>/` if staying on FAT32.
- No hardlinks/symlinks; 2-second timestamp granularity; no permissions.
- Upside: Mac and Windows can both write it.

### Recommended path: convert in place to NTFS, once, before any batch
- Windows `convert <X>: /fs:ntfs` converts FAT32 to NTFS **in place without copying data**, which fits the in-place constraint. Lifts the 4 GB limit, adds journaling, hardlinks, permissions.
- Preconditions (all of Step 0 from Revision 2 first): verified complete SpiderOak baseline of the current state, sample restore passed, drive on stable power, run overnight. Conversion of 4 TB takes hours and is not reversible; interruption is the main risk.
- Verify before relying on it (not confirmed): resulting cluster size (convert generally keeps the FAT cluster size, so slack waste stays), and how SpiderOak reacts afterwards (expect a rescan; content/mtime should be unchanged, so re-upload should not happen, but check).
- **Consequence**: NTFS is read-only on macOS by default. So the drive stays on the Windows machine, which shares the store over SMB (or the manual checkpoint copy runs on Windows via `robocopy` without `/MIR`). The Mac server stages in the final layout and the copy is done from a share.
- Alternatives if conversion is rejected: exFAT (needs a reformat, so data must move off first, which breaks in-place); keep FAT32 and add an "oversize" holding area for >4 GB files plus a loud warning that the volume is non-journaled; or a new disk.

### Postgres storage (refines Revision 7)
- A bind mount does not by itself make the database safer; it only survives a Docker reset. On Docker Desktop, live Postgres files on a bind mount go through the file-sharing layer (slower, weaker fsync guarantees). My earlier lean toward bind mount was too strong.
- **Recommended**: keep the live data on a Docker *named volume* (fast, correct fsync), and treat dumps as the durable copy: scheduled `pg_dump` (+ periodic `pg_basebackup`) written to a **bind-mounted host folder**, then picked up by SpiderOak. Tested restore before the first batch lands.
- A bind mount is acceptable at this catalog size if you prefer to see the files; the dumps are what actually protect you either way.
- **User preference (2026-12-05): volume/folder-level backup is easier.** Accepted. Caveat: copying a *live* Postgres data directory yields an inconsistent copy. Safe options: (a) nightly job that stops the db container, tars/copies the data folder into the SpiderOak-backed tree, restarts it (catalog is small, so downtime is seconds to minutes; agents queue offline); or (b) `pg_basebackup` while running. Keep a `pg_dump` too: it is consistent with no downtime, and restores across Postgres versions where a raw folder copy does not. Test one restore of whichever is chosen before the first batch lands.

## REVISION 9 (2026-12-05): dev environment as built (Mac server)
- **Python policy**: pyenv only (3.14.10), never system/brew Python; one venv per project; `uv` for envs/deps (uv lives in the pyenv 3.14.10 install; `uv venv` does not seed pip). `uv.toml` sets `python-downloads = "never"`, `python-preference = "only-system"`; `.python-version` and `requires-python = ">=3.14,<3.15"` pin the interpreter. Create venvs with an explicit interpreter: `uv venv --python "$(pyenv which python)" .venv`.
- **Shell PATH** (`~/.zshrc`): order is pyenv shims > nvm node > Homebrew > system, with Docker and `~/.local/bin` appended last. Old file backed up at `~/.zshrc.bak-20261205`.
- **Project**: `pyproject.toml` (package `docstore`, src layout). Runtime deps: puremagic, pefile, lief, pymupdf, mutagen, pillow, pillow-heif, exifread, py7zr, yara-python, rapidocr + onnxruntime, psycopg[binary], pgcli, pgvector, ollama, clamd, typer, fastapi, uvicorn, sqlalchemy, alembic, watchdog. Dev: pytest, ruff. All import cleanly on 3.14.10.
- **Brew (native daemons only)**: ClamAV 1.5.5 (user-level service, Unix socket `/opt/homebrew/var/run/clamav/clamd.sock`, no network listener; config in `/opt/homebrew/etc/clamav/`; daily signature refresh via `~/Library/LaunchAgents/local.freshclam.plist`, 03:15 and at login) and Ollama 0.40.21 (user-level service, localhost:11434).
- **Not installed yet, by design**: `rclone` (Google Drive phase), `exiftool` (only for writing dates into Google Photos copies), `osxphotos` (own venv, phone/iCloud phase), `adb`, MSI inspection and Detect-It-Easy equivalents (verify Python options first).
- **Ollama baselines for benchmarking**: `gemma3:12b` (text + vision), `qwen3:14b` (text), `nomic-embed-text` (embeddings). The Ollama library now lists newer families unknown at the time of writing; benchmark candidates on a labeled sample of the user's own files before choosing.

## REVISION 10 (2026-12-06): privacy boundary for the assistant; prototype on ~/Downloads
- **Boundary (user decision)**: local Ollama may read and interpret all files, including sensitive ones. The AI coding assistant (Claude) must not see sensitive contents, names, titles, or summaries. Contents/excerpts never enter Postgres; the catalog holds only an Ollama-written summary (for sensitive files too).
- **Summary safety**: prompt Ollama never to reproduce secrets or identifiers (keys, account/ID numbers, SSNs, addresses); additionally post-filter summaries locally (regex for key-like tokens, long digit runs, emails) before storing.
- **Reporting (updated same day)**: filenames and folder structure are fine for the assistant to see. File contents, extracted text, and Ollama summaries/titles are not: contents live only in process memory during a run (never persisted or cached to disk), and reporting commands refuse to display summaries/titles unless stdout is an interactive TTY. The assistant sees filenames, kind, category, tags, flags, scan results, and aggregates.
- **Review**: the user reviews full results locally in their own terminal (output of `!` commands enters the assistant's context).
- **Prototype scope**: read-only run over a stratified sample (~200 files) of `~/Downloads` (801 files, 3.5 GB: mostly images, audio, PDFs, zips): hash, type detection, metadata extraction, ClamAV, Ollama classification (`gemma3:12b` vs `qwen3:14b`), results into Postgres. No moves, renames, or deletes.

## REVISION 11 (2026-12-06): staged pipeline, dedupe first, taxonomy v2, context rules, redaction audit
- **Priority (user)**: hashing and dedupe come first so backups can be brought under control; classification may lag as long as it eventually completes. Stages are independent, parallel, and resumable because each works off catalog state: `index` (parallel SHA-256, incremental via size+mtime, DB writes on the main thread, re-index never regresses location state for unchanged content) -> `malware` (ClamAV, thread-local clients; blobs whose last result was `error` are retried) -> `classify` (workers read and classify in memory; main thread persists). Reports: `dupes` (groups, reclaimable bytes, cross-machine flag) and `report`.
- **Taxonomy v2** (`PROMPT_VERSION = "v2"`; changing the prompt triggers reclassification): financial, tax, receipt, insurance, medical, medical-learning, legal, identity, employment, cv, certification, education, correspondence, manual-reference, ebook, writing, programming, entertainment, games, music, suno-music, podcast, artwork, suno-artwork, photo, screenshot, software, data, other. Credentials, recovery kits and license keys are category `software` and flagged sensitive. CVs/resumes are NOT sensitive (user decision: equivalent to the public LinkedIn profile).
- **Context signal**: the model sees the file's home-relative path and sibling names/extension counts (`context.py`), and `config/context_rules.toml` supplies path rules (`DOCSTORE_RULES` overrides): a rule may force a category (audio is classified by rules only: folder rule, then genre tag `podcast`, else `music`) or add a hint for the model. Content wins over context.
- **Redaction audit**: `audit` counts (never prints) leftover identifiers or configured name tokens (`REDACT_NAMES`, comma-separated, in `.env`) in classification titles/summaries, tag names and blob metadata; `--fix` scrubs titles/summaries in place. Names are also masked at classification time.
- **Boundary update (user, same day)**: the boundary is the local Python process. Names, titles and summaries in the catalog are fine and the assistant may read the database; what must never be stored or shown is secrets (SSNs, license keys, passwords, account/card numbers, private keys). The redactor covers these (including `password: x` style statements and PEM headers) and `audit` is the safeguard. `REDACT_NAMES` is optional.
- **Extractors added (same day)**: video (PyAV, no brew ffmpeg needed): container/stream metadata plus a 4-frame contact sheet that the vision model sees in memory only; binaries: static metadata only, never executed or mounted (`pefile` for PE: arch, subsystem, compile date, signed, imports, version-info strings; `lief` for Mach-O/ELF; installer extensions flagged); metadata-only classification for kinds with nothing else to show (binaries, video, archives, other), using filename and folder context; JSON/M3U/XML/YAML read as text; xlsx falls back to inline-string and value cells. Type detection now treats legacy/macro Office MIME types on OOXML packages as documents; `KIND_RULES_VERSION` is 2 and `task retype:files` re-applies detection to blobs typed under older rules (never to landed blobs, where kind is fixed).
- **Still later**: speech-to-text for audio and video soundtracks, binary keep-worthiness verdicts, Google Drive/iCloud sources.

## REVISION 12 (2026-12-06): index-time exclusion policy and credential flagging
- **Policy (rules in Postgres `policy_rule`; `policy.py`)** runs before hashing. Excluded from the store and backup: git repos (whole subtree, root flagged for individual review, no bundling), dotfiles and dot-folders, `*.log`/temp files, `node_modules`/`__pycache__`/`venv`, Windows `Program Files`/`AppData`/`ProgramData`, macOS `*.app` and `Library/{Application Support,Caches,Containers}`, Steam `steamapps/{common,shadercache,workshop,downloading,temp}` (Steam `userdata` and screenshots are kept). Directory rules prune whole subtrees, so nothing beneath is hashed or read.
- **Credentials are flagged, not indexed** (user decision): SSH keys and `.ssh`/`.gnupg`/`.aws`/`.kube`/`.azure`/`.docker` contents, `.env`/`.netrc`/`.npmrc`/`.pypirc`, `*.ppk/.pfx/.p12/.kdbx/.bek/.1pux/.1pif`, files named like recovery keys/kits/codes, BitLocker/FileVault/unlock keys, and small `.pem/.key/.asc/.txt` files whose first bytes show a private key (so Keynote `.key` and public certificates are kept). They are never hashed, extracted or classified. Public keys and `known_hosts` are simply excluded.
- **1Password Emergency Kits** are a separate flag (`emergency_kit`): keep offline, do NOT store in 1Password; not indexed.
- **Catalog**: new `path_flag` table (machine, path, kind, rule, size, file_count; never a hash or content) and location state `excluded` (rows are never deleted; already-indexed locations covered by a flag move to `excluded` and drop out of scan/classify queues and dupes). `report:flags` prints the follow-up lists: add to 1Password, emergency kits, repos, and exclusion totals by rule.
- **Excluded is not deletable**: excluded paths never enter the store or backup, so the delete-with-proof rule still blocks removing the source. A later `purge` report will compare exclusions against the existing backup and 4 TB drive.

## REVISION 13 (2026-12-06): photo triage verdicts; sources are only ever deleted by the user
- **No source deletion by the tool (user decision, supersedes any earlier deletion tooling idea)**: nothing in docstore deletes files from a source device or drive. The user deletes source files manually, after confirmation that an entire device's file set has been backed up. docstore's job is to make that confirmation possible: a per-device accounting report listing, for every file seen on the device, which bucket it falls in (in store and confirmed in backup / excluded by policy / flagged credential or emergency kit / repo / junk-discarded / still pending). A device is "ready" only when nothing is pending and every kept hash is confirmed in the backup. Deleting the store's own staging copies, if ever added, still follows the delete-with-proof rule.
- **Triage verdict is a separate dimension from category** (a photo can be category `receipt` and still be junk): `keep`, `junk-candidate` (with reason: receipt, list, fitting-room/mirror selfie, blurry, accidental, duplicate burst), `sensitive-document` (photos of IDs, bills, medical papers; excluded from Google Photos publishing and the browsable set, backed up under sensitive handling), `review` (uncertain; the default for borderline cases, never junk). Stored like classifications: history rows with source/model/version, a human override, and a `current_triage` view; a verdict only proposes, it never deletes.
- **Decision order, cheapest first**: (1) code only: blur, exposure, tiny size, missing camera EXIF (screenshots), perceptual-hash near-duplicates and bursts (keep the sharpest/highest-resolution copy); (2) optional CLIP/SigLIP pass for obvious receipts/lists/documents/screens; (3) the vision model for the remainder, given folder context. Because the run is once-off and a ~100-hour unattended run is acceptable (user), step 2 is an optimization, not a requirement; steps 1 is still run first because it shrinks the set the slow model sees. Runs must be resumable and overnight-safe (`caffeinate`).
- **Near-duplicates matter most for photos**: exact-hash dedupe misses re-saved, resized or recompressed copies (typical of Google Photos and iCloud). Perceptual hashing groups them; the tool proposes the keeper and the rest as duplicates, always with user confirmation.
- **Discarded junk**: a human-confirmed `discard` verdict means the blob is not backed up. Its hash is kept as a tombstone so the same photo arriving from another device is flagged automatically. No quarantine period is needed in the tool because it never deletes from sources.
- **Prompt discipline**: a verdict prompt change forces a full re-run, so before the large photo run, test the prompt on a small labeled sample (~200 photos the user has judged) and measure agreement.
- **Review viewer**: a local-only contact-sheet web viewer (localhost) with keep/discard actions that write human overrides; the assistant never sees the images. Open: the user has not yet confirmed this approach.
- **Sequencing**: after phone and iCloud ingestion. Not built yet.

## REVISION 14 (2026-12-06): rules in Postgres, audit acknowledgements, expunge, canonical restore names
- **Context rules moved to Postgres** (`context_rule`; user decision: personal configuration must not ship in an open-source repo). `task rules` manages them; `config/context_rules.example.toml` documents the format only. A rule may carry a `hint`, an `allow` list (the model's category enum is narrowed for that call, and an answer outside it is rejected), or a forced `category` (audio only). Each classification records the matched rule's fingerprint in `raw.rule_fp`; the work queue re-queues a blob only when its matching rule's fingerprint differs from the stored one, so adding a rule re-runs just the files it covers (no prompt version bump, no view migration). Prompt lab result that motivated `allow`: on suno-folder images a plain hint gave 1/20 `suno-artwork`, a stronger hint 11/20, a narrowed enum 20/20 with clean controls.
- **Extractor redaction**: strings that come from inside a file (PDF title/author, audio/video tags, camera, PE version info) pass through the redactor before they can be stored (`redact.py`).
- **Audit acknowledgements** (`audit_ack`): `audit --ack <sha> --field <f>` marks a reviewed metadata finding as safe, bound to a digest of the exact value (not the value), so it returns if the value changes. `audit --fix` now also scrubs metadata strings. `audit --where` prints sha, filename, field and pattern label, never the value.
- **`expunge <sha>`** (dry run by default): the single deliberate exception to the append-only catalog. For a file whose NAME discloses something, the user renames it on disk, expunges its records, and re-indexes. It deletes the blob's classification, tag links, scan results, locations, acknowledgements and blob row; shared tags and machines are kept; files on disk are never touched.
- **Canonical restore names** (`blob.clean_name`, technical not privacy): duplicates are pruned from the backup (their locations stay recorded); the restore name is `clean_name` if set, otherwise the original name of the OLDEST location (earliest mtime, then first indexed), sanitized for Windows/FAT32 (illegal characters, reserved names, trailing dots, 200-char limit, extension kept or restored). `task names -- show|set|clear`.

## REVISION 15 (2026-12-13): remote agents (DRAFT for review; nothing below is built yet)
Builds on Revision 3 ("Agents (one per machine)"): agents hash where files live, send metadata, and move bytes only when asked. Decisions from the user: Python, same repo, painless install, **nothing that needs native compilation** (it tends to break on Windows; third-party libraries are fine if they are pure Python or ship prebuilt wheels for Windows, macOS and Linux). Applies to Macs now and `bradbury` (Windows, later Linux). The 1 TB SpiderOak recovery on `bradbury` (one tree per old device: three Macs plus `bradbury`'s own Windows tree) is the first customer. The Mac server has about 800 GB free, so bytes cannot pile up there: they flow through, and the permanent store lives on `bradbury`'s external USB drive, in a directory named `archive`.

### What the agent does
- `scan <root> --source <name>`: walk, apply the index policy **locally** (credentials and keys are flagged on the device and never leave it; only path, size and rule are sent), hash with `hashlib` in threads, and register `(path, size, mtime, sha256)` with the server. Paths are recorded relative to the tree root, so a SpiderOak device tree reads like the original machine's paths.
- Incremental: a local SQLite cache (stdlib) of `(path, size, mtime_ns) -> sha256`, the same skip rule as the server-side indexer.
- Bytes move only on request: the server asks for specific hashes (to scan with ClamAV, classify, or land in a batch) and the agent uploads those files. The agent always connects OUT; the server never reaches into a device and Postgres is never exposed.
- Offline-tolerant (Rev 3): scan results are queued locally and sent idempotently when the server is reachable.

### Server (on the Mac)
- Small authenticated HTTP service (`docstore.server`, FastAPI, runs only on the Mac, so it is not bound by the agent's dependency rule).
- Endpoints (JSON; paths as base64 of raw bytes so odd Mac and Windows names survive): `hello` (returns the policy rules from `policy_rule`, so Postgres stays the single source), `scan/begin`, `files` (batches of ~1000), `flags`, `scan/end` (counts and unreadable files), `wanted` (long-poll: hashes the server wants), `blob/<sha>` (PUT with resume offset; HEAD returns bytes received).
- Uploads land in a staging area, are verified against the SHA-256 while streaming, and only then handed to the existing `malware` and `classify` stages. Mismatch (file changed since hashing) means discard and re-hash, never accept.
- Auth: a per-device token from `task agent -- enroll <name>` (a one-time code the device exchanges for a token; only the token's hash is stored). Token files are mode 0600. Optionally cross-check the caller's tailnet identity.
- Network exposure: **nothing listens beyond loopback until the user approves the exact bind address** (the tailnet IP, never the LAN). Per the standing rule, any networking change is asked first.

### Landing in the archive (user decision, 2026-12-13)
- **Every agent works the same way**: connect out to the server, scan, register, upload bytes on request. Nothing is ever pushed to an agent, and no docstore software listens on `bradbury` or any other device. `bradbury`'s own files are treated exactly like any other device's.
- **The server pushes finished files**: after a unique file has been uploaded, scanned (ClamAV) and handed to classification, the server COPIES it to the archive on `bradbury`'s external NTFS drive, `archive/<kind>/<ab>/<sha256>.<ext>`, through the operating system's own file sharing (SMB, over the tailnet only). Copies only: no hard links, no moves. The write is to a temporary name, then renamed, then read back and re-hashed; only then is the blob recorded as `in_store`.
- **Nothing on any source device is ever deleted or changed.** The only thing docstore deletes is its own staging copy on the Mac, after the verified push.
- **Cost accepted**: `bradbury`'s own files cross the network twice (up to the Mac for analysis, back as the archive copy), and the drive must hold the downloaded trees plus the unique-file archive. The analysis needs every unique file on the Mac anyway, so the extra leg is only the push back.
- **Setup on `bradbury`** (user, one-time): share the `archive` folder through Windows file sharing for a dedicated local account with write access to that folder only; allow SMB only from the tailnet range (100.64.0.0/10) in Windows Firewall. On the Mac, the share is mounted for the lander (a networking change: asked first). When `bradbury` moves to Linux, Samba (or an equivalent) replaces the Windows share.
- Staging on the Mac is bounded: when it is full, uploads wait (backpressure). If the share is unreachable, the lander waits and resumes; nothing is lost.

### Catalog changes
- `agent` (name, token hash, os, version, last seen), `scan` (agent, source, root, started, finished, complete, counts), `scan_error` (scan, raw path, error). Sources reuse `machine` (one row per SpiderOak device tree, named e.g. `spideroak:<device>`).
- Unreadable files are recorded, so they appear in accounting instead of vanishing.
- **Deferred (live machines only):** a location state `missing`, set by a scan that finished with `complete=true` for locations under that root it did not see (files deleted or renamed since an earlier scan). The static SpiderOak trees do not need it; it matters once agents rescan live machines. Rows are never deleted.

### Per-source accounting report (`task report:source -- <name>`)
For one device tree: files seen; duplicates of files elsewhere; unique files with bytes received; in store (verified); backed up (verified); excluded by rule, grouped by rule and size (repos, dotfiles, app installs, credentials, logs); unreadable; (later) missing. It lists what is NOT safe, and never declares anything safe: the user decides, and docstore never deletes from a source. Deleting an old SpiderOak tree needs: every unique file in the store and re-verified, new batches uploaded, and a sample restore matched by hash.

### Packaging and install (painless, no compilation)
- Layout in the same repo: `src/docstore/agent/` plus the shared `docstore/policy.py` (stdlib only). Dependency rule, enforced by a test: every agent dependency is pure Python or has prebuilt wheels for Windows, macOS and Linux. The core stays on the standard library (`hashlib`, `sqlite3`, `urllib`) because that keeps the install to one file; a pure-Python library is acceptable where it saves real effort.
- Python: the same version as the project (3.14, via pyenv), so there are no compatibility shims.
- `task build:agent` produces one file, `docstore-agent.pyz` (a zipapp; any pure-Python dependency is bundled into it). Install on any machine: copy the file, then `python3 docstore-agent.pyz enroll --server <tailnet name> --code <code>`, then `... scan <root> --source <name>`. No pip, no venv, no compiler. Config is a JSON file in the user's home.
- Windows now, Linux later: no OS-specific code beyond path handling (long paths on Windows, raw bytes on POSIX).

### Mac-specific policy rules (data, not code)
`._*` AppleDouble files; `*.photoslibrary` internals (keep `originals`, drop derived data and databases); Finder tags and extended attributes do not survive a non-Mac filesystem, so a tree already downloaded to NTFS or exFAT has lost them. Verify that SpiderOak preserved modified times before relying on the "oldest duplicate" naming rule.

### What can and cannot be verified about the SpiderOak download
Docstore has no access to SpiderOak and no known way to ask it for per-file hashes (a search found none documented), so it can never prove a download matches the server. It can show: (1) per-device file counts and total bytes compared with the totals SpiderOak's own client shows (the user reads those); (2) integrity checks on content (archives, PDFs and images that fail to open or decode are listed); (3) agreement between trees (the same file in two device trees must hash identically); (4) a sample re-download of N random files through a second route, compared by hash. The report states these as evidence, never as proof.

### Milestones
M0 server skeleton, enroll, `hello` with rules (loopback only) **[built 2026-12-13: `docstore.server`, `docstore.agent`, `agent` table, `task agent`, `task serve:agent`]**. M1 register-only scan, scan/end, unreadable recording **[built 2026-12-13: `agent scan` (source defaults to the agent's name), `docstore.scans`, `scan`/`scan_error` tables, provisional name-based types at `kind_rules_version` 0; agent-registered rows are never queued by the local stages, which filter on the local machine]** (`missing` is deferred until agents rescan live machines). M2 per-source accounting report **[built 2026-12-13: `task report:sources`, with `--expect-files/--expect-bytes` to compare with an origin's own totals; evidence only, never a verdict]**. M3 wanted/upload pipeline into staging, then the existing stages; M3b the lander (SMB push to the archive, verify, record `in_store`, clear staging). M4 zipapp build and install doc. Batch landing on `bradbury`'s drive follows once these work. Classification stays decoupled and may lag.

### Server as a Docker service (built 2026-12-13)
The agent API server runs from `docker-compose.yml` next to Postgres (`restart: unless-stopped`). A `deps-init` container installs only the `server` dependency group from `uv.lock` into the named volume `docstore-venv`, and only when the lockfile hash changes; the app code is mounted read-only from `./src`, so there is no image to rebuild. The server imports no extraction, classification or malware libraries (a unit test enforces it). It is published on loopback unless `AGENT_BIND` is set in `.env`; setting it to the tailnet address is the networking change that needs approval. A sleeping or powered-off host still means an unreachable server; agents are outbound-only and scans resume from their hash cache.

### Idea (undecided, 2026-12-13): act on whole subtrees, not just files
Prompted by git clones, save-game folders and old dev projects full of build output. Nothing here is decided or built.

**The shape the user prefers (still to be proven):** a model (local Ollama, working on names, folder structure, sizes and dates, never file contents) looks at a *subtree* and proposes one treatment for all of it, which the user reviews. Examples:
- "These are Suno songs: keep each as a single file and organize them with this metadata."
- "This is an old dev project with build output: clean it and zip the source."
- "This is one game's save folder: keep it together as one unit."
- "This is a git clone that is fully on GitHub: record the remote and the commit; no backup needed."

Treatments would be a small fixed set, for example: `keep-files` (default today), `bundle` (a group in the catalog; files stay individual), `zip` (one archive blob), `clean-then-zip`, `record-only` (a verified remote copy exists), `skip`. The proposal is stored with its reasons and applied only after approval; the code, not the model, performs the action.

**Why not simply zip everything cohesive.** A zip makes the unit atomic and restores together by construction, but it hides per-file dedupe and search inside one blob, and it makes the agent create files. A `bundle` in the catalog gets the same restore-together behavior without changing the files. Which to use may differ by subtree, which is the argument for a per-subtree decision. Open: whether bundles alone are enough for save games.

**If zipping is used:**
- Apply the index policy while building the archive. Held-out files (credentials, `.env`, tokens in `.git/config`) stay out and are listed; otherwise a zip would bypass the credential scan.
- Make archives reproducible (sorted entries, fixed settings) so an unchanged folder hashes the same each time, and keep a manifest of the original per-file hashes in the catalog so files inside stay findable.
- Build in a temporary area outside the source folder; delete only that temporary archive. Never write to or delete from the source.

**Verifying git clones against GitHub (agent task).** The `repo` flags are the work queue. On the device holding the repo, read-only git commands collect: remote URL, current commit, uncommitted changes, branches and tags with commits not on the remote, stashes. A `git ls-remote` against the remote confirms the commit exists there. Result: *fully on remote* (clean, everything pushed: record URL and commit) or *has local-only work* (dirty, unpushed, stashed, or no remote: needs a real backup, possibly zipped). Private remotes need credentials; none are sent anywhere without the user's approval. Contacting GitHub is an outbound call to an external service and is confirmed before it is first enabled.

**Related small rule gaps seen on `bradbury`:** the repo marker is single-valued (`.git`), so Subversion working copies are not flagged as repos (their `.svn` folders are already held out as dot-directories); there is no "name starts with" rule for folders such as `_ReSharper.*`. Build output is handled with the path rules `bin/debug`, `bin/release`, `obj/debug`, `obj/release`.

### Open questions
- Tailnet name and port for the server, and the approved bind address (a networking change: asked when we get there).
- Filesystem of `bradbury`'s USB drive (the user will check; FAT32 would cap files at 4 GB, exFAT or NTFS are fine, and it may be reformatted for Linux much later). The store directory is `archive` at the drive's root.

## Requirements (from the user)
- Catalog is the source of truth; S3 holds opaque blobs.
- Dedupe everything; verify integrity (CRC/hash); document each ingest batch; test retrieval.
- Original names/paths are NOT kept in S3 but ARE kept in the catalog for later organizing/tagging.
- Each machine (Windows now, Linux later, mobile eventually) has a local "inbox" directory: dropping files there triggers dedupe -> verify -> upload -> batch record.
- Many small files and many binaries/installers.
- Classification/tagging comes later, via local Ollama.
- Cheap when idle (AWS serverless). **Sensitive content must never leave the user's machines. Minimal ongoing cost.**

## Why not Jevbox (github.com/extend-hq/jevbox)
Reviewed 2026-12-05. It is a team document library (browse/share/chat), not an archival ingest pipeline.
- No dedupe, no tagging (folders only).
- Parsing PDFs/Office/images needs the Extend cloud API; search needs a hosted "decision model". Sends document content to third parties: violates the privacy requirement.
- Needs Postgres + SpiceDB + SMTP + worker; not idle-cheap. 30 MB upload cap; maintainers say fork-as-template, no PRs.
- Possible later use: a read-only browsing UI idea to borrow from, not a foundation.

## Architecture

```
[machine inbox dir] --ingest CLI (python)--> hash, dedupe check, pack, verify
        |                                         |
        | (metadata only: hash, size, path, mtime) v
        |                                   DynamoDB catalog  (source of truth)
        +--- blob / pack upload ----------> S3 (SSE-KMS or client-side encrypted)
```

### Identity & dedupe
- Primary key = SHA-256 of content (also store size, and CRC32 for quick checks). Content-addressed: S3 key `blobs/ab/cd/<sha256>`.
- Dedupe check is a catalog lookup *before* upload, so duplicates cost nothing. Duplicate sightings are still recorded as a new `location` (machine, original path, mtime) on the existing blob; no data is lost about where copies lived.
- Verify after upload: HEAD object + S3 `ChecksumSHA256`, then ranged GET spot-check in the retrieval test. Batch is only marked `verified` when all items pass.
- Near-duplicate (same photo, resized) is out of scope for v1; optional perceptual hash later.

### Catalog (DynamoDB, on-demand billing)
- `blob`: sha256 (PK), size, mime/magic type, s3_key or (pack_id, offset, length), first_seen, verified_at, tags[], classification{...}, sensitivity.
- `location`: sha256 + machine/path (many per blob): original name, path, mtime, device.
- `batch`: batch_id, machine, started/finished, counts (new/dup/failed), verification result.
- Backup: periodic export of catalog to S3 as JSONL (cheap, and protects the source of truth). Alternative considered: SQLite file in S3; simpler, but concurrent multi-machine writes are awkward.

### Small files
Per-object overhead and S3 minimum-size charges make millions of tiny objects costly. Pack small files (< ~128 KB) into append-only packs (~64-256 MB, zip or tar, uncompressed index) and catalog `(pack_id, offset, length)`. Retrieval uses ranged GET. Large files and installers stored as individual blobs.

### Storage tiers / cost
- Intelligent-Tiering or Glacier Instant Retrieval for blobs; Deep Archive only for installers/cold data you accept 12h+ retrieval on.
- Idle cost ≈ storage + a few DynamoDB items. No always-on compute: ingest runs locally; Lambda only if/when needed for mobile uploads.
- Open question: ingest logic purely client-side (client talks directly to S3/DynamoDB with scoped IAM) vs. API Gateway + Lambda. Recommend client-side first (fewer moving parts).

### Mobile (later)
Phone app or sync tool drops into an S3 staging prefix; a processing job pulls to a machine inbox or runs the same ingest. Defer.

## Classification: private and cheap
Principle: **all content analysis happens locally; only derived labels/tags go to the catalog.** Raw text and previews are never sent to a cloud LLM or API.

Tiered pipeline, cheapest first, each tier skips what an earlier one resolved:
1. **Free/deterministic**: libmagic type, extension, size, filename/path heuristics, known-installer detection (signature metadata via `pefile`/`osslsigncode`: product name, vendor, version), EXIF for photos. Resolves most binaries and installers with no AI.
2. **Local extraction**: `pdftotext`, `tesseract` OCR (images/scans), office/text parsers. Output stays on disk.
3. **Local LLM via Ollama**: send only a truncated excerpt (first ~2-4k tokens) of extracted text to a small model (e.g. 3-8B class); constrained JSON output: `{category, tags[], title, sensitive: bool}`. Run only on unique blobs (dedupe already shrinks the workload). Cost: electricity only.
4. **Sensitivity flagging**: regex/local checks (SSN, account numbers, tax/medical keywords) set `sensitivity` so those items get a stricter bucket/KMS key and are excluded from any future sharing/export.
5. **Review queue**: low-confidence results go to a CLI/TUI review list; user-confirmed tags override model tags (`source: human`).

Guardrails: Ollama bound to localhost; no outbound calls in the classifier process (document this, optionally firewall it); model and prompt version stored with every classification so results can be re-run when models improve.

Encryption: SSE-KMS at minimum. Consider client-side encryption (e.g. age) for sensitive blobs if you don't want AWS able to read them at all; tradeoff is losing server-side features, which this design does not need.

## Binaries and installers: identify and judge keep-worthiness
Goal: know what each executable/installer *is* and whether it's worth keeping, **without ever executing it**. Static analysis only; no AI needed for most of it.

### Identification (all local, offline)
- **Known-file hash lookup**: NIST NSRL (free, downloadable) matches hashes of known commercial software/OS files, so many exes get a product name for free. Optional, opt-in: VirusTotal hash lookup sends only the hash, never the file (reveals what you own, so off by default).
- **Format detection**: libmagic plus Detect-It-Easy (`diec`) / YARA rules to separate PE (Win32/64, 16-bit NE/DOS), ELF, Mach-O, MSI, `.deb`/`.rpm`, APK, DMG, ISO, and self-extracting archives.
- **PE metadata** via `pefile`: machine type (x86/x64/ARM), subsystem, minimum OS version, compile timestamp, .NET vs native, version-info resource (ProductName, CompanyName, FileVersion), Authenticode signer and cert dates.
- **Installer type**: NSIS, Inno Setup, InstallShield, WiX/MSI, etc. MSI Property tables read with `msitools`/`olefile` give ProductName/Version without installing.
- **Malware screen**: ClamAV scan locally; hits are quarantined (tagged, kept, never opened or restored casually).

### Keep-worthiness verdict: `keep` / `review` / `discard-candidate`, with stored reasons
Never auto-deletes; only tags. Heuristics:
- **Keep (abandonware signal)**: min OS is 9x/NT4/XP/DOS or 16-bit, old compile year, vendor defunct or product unlisted => likely hard to re-obtain. Especially keep installers of software you actually used (cross-reference with your own documents that mention the product).
- **Keep**: drivers for hardware you own; license/serial-bearing installers; the oldest and the latest version of each product (group by product/vendor).
- **Review**: multiple versions of the same product (keep oldest + latest, review middle); unknown-vendor unsigned binaries; large installers (cost).
- **Discard-candidate**: current, freely downloadable redistributables (VC++ runtimes, recent .NET, browsers' web installers); tiny stubs/downloaders that just fetch from a dead URL; corrupt or truncated files; superseded point releases.
- **Runnability note**: record "needs: Win98/XP/DOS, x86" so you know whether it needs an emulator or VM (86Box/PCem, QEMU, DOSBox, Wine) rather than treating "can't run today" as a reason to discard.

### Catalog fields
`binary{format, arch, min_os, compiled, vendor, product, version, signer, signed_valid, installer_type, nsrl_match, av_result, runnable_on, keep_verdict, reasons[]}`; also group key `product_id` for version-grouping.

### Safety
- Parse, never execute. Parsers can have bugs, so run the analysis as a non-admin user, ideally in a container/VM with no network.
- Don't recursively unpack installers by default (zip bombs, huge payloads); if extracting for inspection use `7z` with size/depth limits.
- Ollama's role is optional and small: given the *extracted metadata/strings* (not the binary), normalize messy product names and suggest tags. Everything stays local.

## Build order
1. Ingest CLI: hash, catalog lookup, upload, batch record, verify, retrieval test (Windows inbox first).
2. Packing for small files.
3. Catalog export/backup + restore drill.
4. Tier 1-2 classification (no AI), including the binary/installer static analysis and keep-verdicts above.
5. Ollama tier + review queue.
6. Linux/mobile support; optional read-only browse UI.

## Open questions
- Total volume and file count (drives pack sizing and tier choice)?
- Which Ollama models are installed / how much RAM/GPU?
- Windows machine: how long until it's cleaned off? Inbox watcher (service) vs. manual run?
- Is client-side encryption wanted for sensitive items?
- Retrieval needs: by hash, by tag, by original path; any full-text search wanted (local index, e.g. SQLite FTS built from extracted text)?
