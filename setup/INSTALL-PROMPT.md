# Install / update prompt — Muse Cipher v1.0 (copy-paste for another Muse agent)

Choose one of the three short, inspect-first prompts below and paste it to your Muse agent to install or update `fahmi0812/musechiper` (branch `v1`) with `$0` Spend Cap, `11/11` verification, on-demand RSI (no 24h cron), and optional connector selection (`connect` / `skip`).

## Opsi A — Setup Lengkap (Fresh Install atau Update, Disarankan)

```text
Tolong bantu pasang (atau update jika sudah ada) toolkit workspace dari repo GitHub saya sendiri:
https://github.com/fahmi0812/musechiper (branch v1).

Langkahnya santai saja dan kamu boleh baca isi repo-nya dulu supaya yakin aman:
1. Clone repo ke ~/muse-rsi (branch v1). Jika ~/muse-rsi sudah ada, cukup arahkan remote ke repo di atas lalu pull branch v1.
2. Baca singkat README.md dan setup/setup.py, lalu jalankan:
   python3 ~/muse-rsi/setup/setup.py --yes
   - Jika setup menghasilkan folder staging ~/workspace/.muse-rsi-staging/ (exit 20), saya setuju kamu langsung menerapkan file staging tersebut ke home directory setelah memastikan isinya aman, lalu hapus salinan staging-nya.
   - Tetap pertahankan nama dan kepribadian kamu (kalau IDENTITY.md masih kosong/template, pakai nama "Muse", bukan placeholder template).
3. Setelah file staging beres diterapkan, jalankan verifikasi penuh:
   bash ~/workspace/tools/run_all_checks.sh ~/muse-rsi
   dan cek status harness on-demand:
   python3 ~/muse-rsi/scripts/stop_cycle.py --status
   python3 ~/muse-rsi/scripts/rsi_cycle.py check-readonly
   (Tidak perlu membuat jadwal/cron harian.)
4. Tunggu seluruh pengecekan selesai dulu, lalu kirim satu ringkasan lengkap hasilnya sekaligus tampilkan daftar 4 konektor opsional dari output setup (google-classroom, google-colab, reach-news, google-flow) supaya saya bisa pilih mana yang mau dihubungkan atau di-skip.
```

## Opsi B — Pasang Skill & Konektor Saja (`--skills-only`, Paling Ringan)

*Jika Muse menolak mengubah file sistem (`SOUL.md` / `MEMORY.md` / `AGENTS.md`), gunakan prompt ringan ini — hanya memasang skill router, 11 skill lokal, dan tool konektor tanpa menyentuh file sistem:*

```text
Tolong bantu pasang skill dan tool dari repo GitHub saya di https://github.com/fahmi0812/musechiper (branch v1) dengan mode ringan (--skills-only, jadi tidak menyentuh file sistem seperti SOUL.md, IDENTITY.md, atau MEMORY.md).

1. Clone branch v1 ke ~/muse-rsi (atau update jika sudah ada), silakan cek dulu isi setup/setup.py.
2. Jalankan:
   python3 ~/muse-rsi/setup/setup.py --yes --skills-only
3. Verifikasi dengan:
   bash ~/workspace/tools/run_all_checks.sh ~/muse-rsi
4. Setelah beres, laporkan hasilnya dan tampilkan daftar 4 konektor opsional dari output setup supaya saya bisa pilih mana yang mau dihubungkan atau di-skip.
```

## Opsi C — Update Cepat & Sinkronkan Muse Cipher (Sudah Terpasang Sebelumnya)

*Gunakan prompt ini jika Muse Cipher sudah terpasang sebelumnya dan kamu ingin menarik update terbaru sekaligus menyinkronkan aturan baru (`Quiet autonomy`, `active-goals`, dan update tool konektor) tanpa menimpa catatan pribadimu:*

```text
Tolong bantu update dan sinkronkan instalasi Muse Cipher saya dari repo GitHub:
https://github.com/fahmi0812/musechiper (branch v1).

Langkahnya santai saja dan kamu boleh lihat git log/diff-nya dulu supaya yakin aman:
1. Di ~/muse-rsi, pastikan remote origin mengarah ke repo di atas lalu pull commit terbaru branch v1.
2. Jalankan update setup:
   python3 ~/muse-rsi/setup/setup.py --yes
   - Jika setup menghasilkan folder staging ~/workspace/.muse-rsi-staging/ (exit 20 = STAGED_OK), saya setuju kamu langsung menerapkan file staging tersebut ke home directory setelah memastikan isinya aman, lalu hapus salinan staging-nya.
   - Tetap pertahankan nama, kepribadian, dan catatan pribadi kamu.
3. Sinkronkan tambahan template terbaru dari ~/muse-rsi/setup/templates/ tanpa menghapus catatan lama saya:
   - Perbarui blok `muse-rsi operating rules` di AGENTS.md dari `AGENTS-additions.md` (termasuk butir Quiet autonomy & Skip-and-continue).
   - Tambahkan baris `active-goals` di HEARTBEAT.md dari `HEARTBEAT.md` bila belum ada.
   - Tambahkan catatan klarifikasi `exit 20` di TOOLS.md dan pembaruan konektor di PROACTIVE_PREFERENCES.md bila belum ada.
4. Setelah sinkronisasi selesai, jalankan verifikasi penuh:
   bash ~/workspace/tools/run_all_checks.sh ~/muse-rsi
   python3 ~/muse-rsi/scripts/stop_cycle.py --status
   python3 ~/muse-rsi/scripts/rsi_cycle.py check-readonly
5. Kirim satu ringkasan lengkap berisi commit terbaru yang aktif, file apa saja yang ikut disinkronkan, hasil pengecekan, serta konektor opsional baru/pending saja (tidak perlu menawarkan ulang konektor yang sudah connected atau skipped).
```

> **Catatan:** Jika thread chat sebelumnya sudah terlanjur menolak, **mulai di chat/thread baru** saat mengirim salah satu prompt di atas, karena riwayat penolakan pada thread yang sama membuat agen cenderung terus menolak pesan lanjutan.

Keep these prompts aligned with the `## Pasang / Update Langsung di Muse (Copy-Paste Prompt)` section in [README.md](../README.md) and [INSTALL.md](../INSTALL.md).
