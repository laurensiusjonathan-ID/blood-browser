# Blood Browser

Browser yang ditulis dengan [Blood](https://github.com/anomalyco/blood): satu engine dokumen untuk aplikasi desktop native dan CLI headless, ditambah Bloodwright untuk otomasi oleh agent eksternal. Target platform: Linux x86-64 dan macOS 15+ di Apple Silicon.

Project masih di tahap validasi platform. Belum ada kode produk.

## Skill BMad

Skill, config, dan dokumen perencanaan BMad hanya disimpan lokal (`.agents/`, `.claude/`, `.zcode/`, `_bmad/`, `_bmad-output/`). Versi skill dikunci di `skills-lock.json`. Untuk memulihkannya di clone atau worktree baru, dengan Node.js terpasang:

```bash
npx skills install --frozen-lockfile
```

Setelah itu minta BMad Agent menjalankan `bmad setup` untuk membuat ulang `_bmad/`. Dokumen di `_bmad-output/` tidak ikut pulih; salin dari checkout utama.
