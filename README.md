# Blood Browser

Browser yang ditulis dengan [Blood](https://github.com/anomalyco/blood): satu engine dokumen untuk aplikasi desktop native dan CLI headless, ditambah Bloodwright untuk otomasi oleh agent eksternal. Target platform: Linux x86-64 dan macOS 15+ di Apple Silicon.

Validasi platform (E00) sudah ada: jendela native dengan frame uji dari CPU, ekspor PNG, komunikasi antarproses, sandbox renderer, dan CI di kedua OS. CLI uji dapat membaca satu dokumen HTML lokal melalui renderer terisolasi. Gunakan hanya data sintetis. CSS dan jaringan belum tersedia.

## Skill BMad

Skill, config, dan dokumen perencanaan BMad hanya disimpan lokal (`.agents/`, `.claude/`, `.zcode/`, `_bmad/`, `_bmad-output/`). Versi skill dikunci di `skills-lock.json`. Untuk memulihkannya di clone atau worktree baru, dengan Node.js terpasang:

```bash
npx skills install --frozen-lockfile
```

Setelah itu minta BMad Agent menjalankan `bmad setup` untuk membuat ulang `_bmad/`. Dokumen di `_bmad-output/` tidak ikut pulih; salin dari checkout utama.

## Local document test

Build the renderer beside the headless client. The option and JSON format are test-only and may change before the public CLI contract is defined.

```bash
BLOOD=$(python3 tools/toolchain.py path)
"$BLOOD" build browser/renderer -o out/browser-renderer
"$BLOOD" build browser/headless -o out/headless
out/headless --read-document index.html --root tests/fixtures/atlas
python3 tools/document_probe.py
```

Use a relative name under the chosen root. The controller rejects symlinks below it. Linux uses strace to check file opens, writes on refusal and network calls. macOS marks these traces inapplicable. Both platforms run the confined outbound denial test.

## CI Report and Local Checks

Each `foundation` CI run checks Linux and macOS on the same checked-out commit, scans all uploaded files (`tools/artifact_scan.py`), builds one report per OS (`out/report/{linux,macos}.json`), combines them into `out/report/combined.json` and `out/report/summary.md`, and runs the offline release simulation (`tools/release_gate.py`).

- **Reading the report:** Each platform lists all thirteen mandatory checks (`toolchain`, `verify`, `depgraph`, `pattern`, `png`, `ipc`, `sandbox`, `document`, `window`, `frame`, `shell`, `baseline`, `ci_steps`) with outcome (`passed`, `untested`, `failed`), case counts, and every non-passed case ID and reason. Missing or stale-revision inputs become `untested`; malformed, skipped, truncated, duplicate-ID, contradictory, or stats-tampered inputs become `failed`. `evidence` holds S2 native/PNG pixel comparisons, sandbox/IPC access decisions, per-field Atlas comparisons, document access results and desktop shell verdicts, and S8 metrics (with sample counts, excluded runs, host details, and the note that CI runners are not the OQ-1 reference device).
- **Normal CI vs full baseline:** PR runs use the baseline smoke mode (`untested`: `smoke run, not a baseline`); macOS also leaves `window/req06_no_window_server` `untested` (documented runner limit). Both block `release_gate.py simulate`, which prints refusal reasons in the job summary; only unexpected refusals fail the `report` job. Dispatch `foundation` with `full_baseline=true` to run the 30-run, 30 s settle baseline on both OSes.
- **Run locally (Linux or macOS):** Local runs cannot produce `ci_steps` or a CI job result, so a local release simulation always refuses.

```bash
python3 tools/toolchain.py install && python3 tools/wgpu.py install # wgpu on Linux only
OS=$(python3 -c 'import sys; sys.path.insert(0,"tools"); import common; print(common.os_key())')
REV=$(git rev-parse HEAD)
python3 tools/toolchain.py probe --out "out/$OS/toolchain.json"
python3 tools/verify.py --out "out/$OS" && python3 -m unittest discover -s tests
python3 tools/window_probe.py --out "out/$OS" && python3 tools/frame_probe.py --out "out/$OS"
python3 tools/baseline.py --runs 3 --settle 2 --out "out/$OS" # or --runs 30 --settle 30
python3 tools/artifact_scan.py --path "out/$OS"
python3 tools/platform_report.py build --os "$OS" --revision "$REV" --in "out/$OS" --out "out/report/$OS.json"
python3 tools/platform_report.py combine --revision "$REV" --"$OS" "out/report/$OS.json" --out out/report/combined.json
echo '[]' > out/issues.json
python3 tools/release_gate.py simulate --report out/report/combined.json --revision "$REV" --issues out/issues.json
```
