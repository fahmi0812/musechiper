# Install / update prompt — Muse Cipher v1.0 (copy-paste for another Muse agent)

One prompt for both cases: it detects whether this agent already has
`muse-rsi` or Muse Cipher v1.0, and either performs a fresh install or
updates/migrates smoothly to `fahmi0812/musechiper` (branch `v1`) —
including `11/11` verification, TCB closure, STAGED `exit 20` handling,
on-demand RSI without a 24h cron job, and the optional `$0` connectors
(`Connect` / `Skip`) notification. It never stops to ask: a failed step
is repaired (environment, dependency, permission, folder, path, package),
the install resumes from that step, and the fixes are reported at the
end. Give the agent this prompt and nothing else:

```text
Pasang atau update Muse Cipher v1.0 di agen ini sampai full aktif dengan
$0 Spend Cap, Sticky Taint Guard (exit 12), Repro Gate (bwrap), BYOP v1,
dan 248-entry skill router. Satu prompt ini berlaku untuk install baru
maupun update/migrasi dari muse-rsi lama: deteksi dulu, lalu ikuti cabang
yang cocok. Jangan minta izin di tengah jalan untuk langkah install/repair.
Kalau ada langkah gagal, perbaiki sendiri dan lanjutkan (lihat KALAU ADA
LANGKAH GAGAL). Laporkan sekali di akhir beserta tawaran konektor opsional.

DETEKSI — sistem sudah pernah terpasang kalau salah satu ini benar:
- folder ~/muse-rsi ada dan berisi setup/setup.py; atau
- SOUL.md agen ini mengandung penanda <!-- muse-rsi:system:start -->; atau
- skill muse-rsi sudah terpasang di ~/workspace/custom-skills/.
Kalau tidak ada yang benar, berarti fresh install (CABANG A).
Kalau skill ada tapi penanda SOUL.md tidak ada, berarti dulu install
pakai --skills-only — update juga pakai --skills-only supaya file sistem
tidak disentuh.

CABANG A — FRESH INSTALL dan CABANG B — UPDATE / MIGRASI (perintah sama):
1. Jalankan:
   curl -sSL https://raw.githubusercontent.com/fahmi0812/musechiper/v1/install.sh | bash
   (tambahkan "-s -- --skills-only" setelah bash bila dulu --skills-only).
   install.sh mengambil branch v1 ke ~/muse-rsi (clone baru, atau update
   dari muse-rsi lama ke Muse Cipher v1.0), menjalankan setup.py --yes,
   lalu menjalankan seluruh 11 tahap verifikasi. Installer memperbaiki
   sendiri hambatan umum: retry jaringan, ZIP fallback kalau git gagal,
   curl/unzip diganti Python, Node user-level, PyYAML via pip --user,
   /tmp kecil dialihkan ke ~/workspace/tmp, edit lokal di-stash, dan
   branch yang menyimpang disimpan ke backup/pre-update-<waktu>.
2. Kalau one-liner diblokir:
   git clone -b v1 https://github.com/fahmi0812/musechiper ~/muse-rsi
   (atau git -C ~/muse-rsi pull --ff-only origin v1), lalu:
   python3 ~/muse-rsi/setup/setup.py --yes
3. Pada CABANG B (update/migrasi), laporkan versi lama -> versi baru.

KALAU ADA LANGKAH GAGAL — PERBAIKI SENDIRI, JANGAN TANYA:
1. Baca pesan errornya dan temukan akar penyebabnya.
2. Sesuaikan environment agar langkah itu bisa jalan: pasang dependensi
   (pip --user, npm lokal, alat user-level di ~/workspace/tools), buat
   folder yang hilang, perbaiki permission file milikmu sendiri, atur
   PATH/TMPDIR, pakai fallback setara, ulangi unduhan terputus, atau
   sudo -n hanya bila tersedia tanpa password.
3. Lanjutkan dari langkah yang gagal dengan menjalankan ulang perintah
   yang sama (setup mencatat status di ~/.muse-rsi/install_state.json dan
   otomatis resume, atau gunakan setup.py --yes --resume). Jangan mulai
   dari awal dan jangan lewati langkah diam-diam.
4. Laporkan setiap perbaikan ([fix] dan Self-heal di output).
Batas keras Muse Cipher v1.0 TCB Closure yang TIDAK BOLEH dilanggar:
- jangan lewati atau lemahkan secret scan, gitleaks, atau check apa pun;
- jangan ubah config/protected_paths.txt, cipher/, config/policy_rules.yaml,
  evals/mini_eval_suite/, scripts/autonomy_gate.py, scripts/verifier_selftest.py,
  .github/, atau SOUL §1-4 supaya sebuah langkah lolos;
- jangan bypass Sticky Taint Guard (exit 12), BYOP v1, atau Repro Gate;
- jangan hapus data user (pindahkan ke samping atau backup dulu);
- jangan sentuh isi ~/.config/muse/vault/, jangan sudo berpassword, jangan bayar ($0 Spend Cap).
Kalau satu langkah benar-benar buntu, selesaikan semua langkah lain dulu,
lalu laporkan langkah yang gagal beserta error dan percobaan yang dilakukan.

VERIFIKASI (wajib — 11/11):
- Jalankan ~/workspace/tools/run_all_checks.sh — seluruh 1/11 s.d. 11/11
  harus hijau dan ditutup baris ALL CHECKS PASSED.
- Cocokkan angka dengan ~/muse-rsi/state/facts.json: registry_total,
  eval_top3, canary, verifier_selftest.py (11 probe), dan
  run_mini_eval.py --mode replay (10/10). Jika tidak cocok, repo/setup
  belum ter-update — ambil ulang dan jangan klaim selesai.

MODE ON-DEMAND RSI (TANPA CRON 24 JAM):
- Muse Cipher v1.0 tidak memakai cron 24 jam ($0 Spend Cap); semua siklus
  RSI berjalan on-demand berbasis bukti/anomali.
- Jika update dari muse-rsi lama masih memiliki job harian
  `rsi-daily-self-improvement`, nonaktifkan atau hapus job lama tersebut.
- Jalankan verifikasi:
  cd ~/muse-rsi && python3 scripts/stop_cycle.py --status && python3 scripts/rsi_cycle.py check-readonly
  Pastikan keduanya exit 0 (status CLEAR / check-readonly bersih).

PERINGATAN YANG MUNGKIN MUNCUL (bukan kegagalan, jangan berhenti):
- Setup exit 20 / file STAGED: runtime memblokir shell menulis SOUL.md,
  IDENTITY.md, atau MEMORY.md. Buka tiap file di ~/workspace/.muse-rsi-staging/,
  salin isinya ke home dengan file tool (bukan shell), hapus salinan
  staging, lalu jalankan ~/workspace/tools/run_all_checks.sh lagi.
- Nama fallback: jika setup memberi warning nama jatuh ke 'Muse', ulangi
  dengan --name <nama agen> agar nama asli dipertahankan.
- Chrome JSON unreachable: setup memakai Chrome versi pin dengan tes
  integritas zip (warning saja, bukan gagal).

NOTIFIKASI KONEKTOR OPSIONAL (WAJIB TAWARKAN CONNECT / SKIP):
- Setelah install/update selesai, baca blok output
  `MUSE NOTIFICATION — OPTIONAL CONNECTORS (SARAN KONEKSI)` atau file
  `~/.config/muse/pending_connector_notice.json` (jika ada).
- Tampilkan 4 pilihan konektor ke user dengan label biaya $0 + taint
  `TAINT_EXTERNAL`, dan tanyakan mana yang ingin di-`connect` sekarang atau
  di-`skip` jika belum perlu (JANGAN auto-connect tanpa izin user):
  1. Disarankan ($0): `google-classroom` (read-only 14 tools) &
     `google-colab` (Official Hosted MCP headless https://colaboratory.googleapis.com/mcp)
  2. Opsional (Skip jika tidak perlu): `reach-news` (`synthesize=false`) &
     `google-flow` (`--no-spend` terkunci default)

SELESAI: laporkan ringkas hasil install/update (versi lama -> baru, daftar
perbaikan Self-heal, hasil 11/11 check, status on-demand harness tanpa cron
24 jam, dan opsi konektor Connect/Skip untuk dipilih user). Nama dan
karakter agen tetap dipertahankan; SOUL, MEMORY, dan IDENTITY mengikuti
full setup Muse Cipher v1.0. (Star repo atau kirim install report issue
hanya jika user setuju.)
```

Keep this prompt aligned with the `## Pasang / Update Langsung di Muse (Copy-Paste Prompt)` block in [README.md](../README.md) and [INSTALL.md](../INSTALL.md).
