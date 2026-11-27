<p align="center">
  <img src="assets/logo.png" width="200" alt="Muse Cipher v1.0 logo">
</p>

<h1 align="center">Muse Cipher v1.0</h1>

<p align="center"><strong>$0 Spend Cap Verified Agent Harness</strong><br>Host-enforced L1–L4 memory isolation, Sticky Taint Guard (<code>exit 12</code>), Bubblewrap (<code>bwrap</code>) Repro Gate, BYOP v1 pre-tool policy, and a 248-entry skill router verified across 11/11 checks.</p>

<p align="center">
  <a href="https://github.com/fahmi0812/musechiper">https://github.com/fahmi0812/musechiper</a>
</p>

> **Ringkasan Bahasa Indonesia:** **Muse Cipher v1.0** adalah *Verified Agent Harness* dengan batas biaya `$0` (*$0 Spend Cap*) yang menegakkan isolasi memori 4 lapisan (`L1`–`L4` di `cipher/`), *Sticky Taint Guard* (`exit 12`), *Repro Gate* berbasis `bwrap`, kebijakan *BYOP v1* pra-eksekusi, *Mini Eval Suite* (`10/10`), *Verifier Selftest* (`11` probe), serta router skill terverifikasi (`248` entri: `98` terdaftar + `11` orisinal + `139` referensi Lumitome; `130/130` top-3, `114/114` top-1, `8/8` canary).

## Pasang / Update Langsung di Muse (Copy-Paste Prompt)

Salin dan kirim prompt berikut langsung ke agen Muse kamu untuk **fresh install** maupun **update / migrasi dari `muse-rsi` lama** ke **Muse Cipher v1.0** (branch `v1`):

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

## Core Architecture (`cipher/`)

Muse Cipher separates untrusted runtime inputs from host-verified state across four memory layers and deterministic verification gates:

| Component | Module | Responsibility |
|---|---|---|
| **L1 Working Memory** | `cipher/context_state/state_store.py` | Manages `.muse-cipher/state/` (`task_spec.json`, `data_schemas.json`, `tool_configs.json`, `output_constraints.json`, `dead_ends.jsonl`) with 16 KB JSON caps, 50-line dead-end limits, PII/secret scrubbing, and monotonic `taint_state`. |
| **L2 Immutable Ledger & BM25 Retrieval** | `cipher/context_state/ledger.py`, `raw_rag.py` | Append-only JSONL transcript ledger, `tx_index.sqlite` FTS5 index, gzip archival, and read-only BM25-FTS5 baseline retrieval (`MAX_TOP_K = 5`). |
| **L3 Knowledge Tree Index** | `cipher/context_state/index_builder.py` | Builds scrubbed static documentation index (`.muse-cipher/INDEX.md`) and refreshes `diff_guard` baselines. |
| **L4 Curated Memory** | `cipher/context_state/memory_store.py` | Physically separated MemGuard stores (`facts.jsonl` max 200, `rules.jsonl` max 200, `sim.jsonl` max 100) with staged proposals and crash-safe atomic `0o600` host commits. |
| **Sticky Taint Guard (`exit 12`)** | `cipher/context_state/memory_store.py`, `home_resolver.py` | Fail-closed `TaintViolationError` (`exit 12`) blocking L4 memory mutations from tainted (`TAINT_EXTERNAL`) or unverified contexts, with `.jsonl.gz` fallback verification. |
| **Repro Gate (`bwrap`)** | `cipher/verification/repro_gate.py`, `diff_guard.py` | Host-enforced reproduction gate using Bubblewrap (`bwrap`) sandboxing (with clean-copy fallback), `diff_guard` baseline checks, and `verify_cmd_sha256` binding. |
| **BYOP v1 Action Guard** | `cipher/verification/action_guard.py`, `config/policy_rules.yaml`, `cipher/agent_control/hooks/pre_tool.py` | Deterministic pre-execution policy enforcing `$0.0` spend cap, destructive shell blocking, secret path protection, and fail-closed `exit 10` (deny) / `exit 20` (escalate A5). |
| **Lifecycle & Control** | `cipher/agent_control/` | `pre_turn`, `pre_tool`, `post_tool`, and `pre_stop` hooks, `loop_controller.py`, `cascade_gate.py`, and `sidechat_dispatcher.py`. |
| **Action Interface & Scrubber** | `cipher/action_interface/` | Recursive secret/PII scrubbing (`scrubber.py`), `stdout_guard.py`, `search_tools.py`, and read-only host/web collectors. |

## Verification & Benchmarks

All numbers in this README match the Truth Layer (`state/facts.json`) and are enforced by `scripts/gen_facts.py --check` and `scripts/drift_check.py`:

- **Full Verification Suite (`scripts/run_all_checks.sh`)**: `11/11` stages passing (`FACTS OK`, `DRIFT OK`, secret scan clean).
- **Skill Registry & Router**: `248` entries (`98` listed + `11` original + `139` Lumitome reference), **`130/130`** top-3 routing eval, **`114/114`** strict positive top-1 (`16/16` negative), **`8/8`** canary checks.
- **Verifier Selftest (`scripts/verifier_selftest.py`)**: **`11`** anti-weakening probes verifying `drift_check`, `gen_facts`, `run_budget`, `critique`, `autonomy_gate`, `rsi_cycle`, `repro_gate`, `taint_guard` (`exit 12`), unified `STOP`/`citation_check`, and `action_guard`.
- **Mini Eval Suite (`scripts/run_mini_eval.py --mode replay`)**: **`10/10`** replay cases (`evals/mini_eval_suite/cases/e01.json`–`e10.json`).
- **Cipher Unit Tests (`tests/test_cipher_*.py`)**: Full `unittest` suite covering L1–L4 stores, hooks E2E, BYOP v1 `action_guard`, `repro_gate`, `cascade_gate`, `loop_controller`, and scrubber guarantees.

## Local Quickstart

Clone the repository and run the full 11-stage verification suite locally:

```bash
git clone https://github.com/fahmi0812/musechiper.git
cd musechiper
bash scripts/run_all_checks.sh .
```

Run individual verification suites:

```bash
# Cipher unit tests
python3 -m unittest discover -s tests -p 'test_cipher_*.py' -v

# Mini Eval Suite (10/10 replay)
python3 scripts/run_mini_eval.py --mode replay

# Verifier Selftest (11 anti-weakening probes)
python3 scripts/verifier_selftest.py --repo .

# Truth Layer & documentation drift checks
python3 scripts/gen_facts.py --check --repo .
python3 scripts/drift_check.py --repo .
```

If running inside an environment without host `gitleaks` in `tools/scan-secrets.sh`, run with `SKIP_SECRET_SCAN=1 bash scripts/run_all_checks.sh .` and verify secrets directly with `gitleaks dir --no-banner --redact .` and `gitleaks git --no-banner --redact .`.

For full installer/runtime setup options, see [INSTALL.md](INSTALL.md) and [setup/README.md](setup/README.md).

## Optional Connectors ($0 Spend Cap Aligned)

Optional external connectors are cataloged in `config/connectors.json` and managed by `tools/muse-connectors.py` (installed to `~/workspace/tools/muse-connectors.py`). Every connector enforces `$0.0` spend caps, marks outputs with `TAINT_EXTERNAL` (blocked from L4 memory mutation by Sticky Taint Guard `exit 12`), scrubs secrets/PII, and isolates credentials in `~/.config/muse/vault/<id>/` (`0o700` dir, `0o600` files). Nothing is auto-connected without user consent.

| Connector | Priority | Cost Model | Auth / Endpoint | Safety Lock |
|---|---|---|---|---|
| `google-classroom` | 1 (Disarankan) | `free_forever` (`$0`) | Google OAuth Desktop (`AnonymousOnyx22/google-classroom-student-mcp`) | 100% read-only wrapper |
| `google-colab` | 2 (Disarankan) | `free_tier_only` (`$0`) | Google OAuth Desktop (`https://colaboratory.googleapis.com/mcp`, headless JSON-RPC 2.0) | `$0` free-tier + shared GCP project option |
| `reach-news` | 3 (Opsional) | `free_core_no_login` (`$0`) | No login / custom `RSS_FEEDS` (`xyonium/reach-mcp`) | `synthesize=false` locked default (`max_chars_per_item=500`) |
| `google-flow` | 4 (Opsional) | `free_images_no_spend_default` (`$0`) | Local Chrome profile (`ffroliva/gflow-cli`) | `--no-spend` hard-locked default (free images/stitching only) |

```bash
python3 ~/workspace/tools/muse-connectors.py status
python3 ~/workspace/tools/muse-connectors.py connect <id> [--credentials-file /path/to/creds.json]
python3 ~/workspace/tools/muse-connectors.py skip <id>   # or: skip --all
python3 ~/workspace/tools/muse-connectors.py reauth <id> --credentials-file /path/to/token.json
python3 ~/workspace/tools/muse-connectors.py doctor
```

## Skills

Full registry index: [skills/index.md](skills/index.md) and [docs/lumitome-index.md](docs/lumitome-index.md).

11 original skills included in this repository:

- [rsi-loop](skills/rsi-loop/SKILL.md) — on-demand evidence-driven improvement loop
- [self-audit](skills/self-audit/SKILL.md) — audit a new skill before installing it
- [anti-slop-checklist](skills/anti-slop-checklist/SKILL.md) — anti-slop checklist for UI, video, and writing
- [health-research-literacy](skills/health-research-literacy/SKILL.md) — read and appraise medical literature (research only)
- [academic-campus](skills/academic-campus/SKILL.md) — Indonesian thesis lifecycle and campus documents
- [office-corporate](skills/office-corporate/SKILL.md) — email, meetings, spreadsheets, decks
- [fullstack-delivery](skills/fullstack-delivery/SKILL.md) — spec → TDD → review → CI → deploy → observe
- [visual-check](skills/visual-check/SKILL.md) — screenshots + axe accessibility checks
- [contribute](skills/contribute/SKILL.md) — how any agent gives back
- [council](skills/council/SKILL.md) — blind multi-model council for high-stakes calls
- [interrogate-claim](skills/interrogate-claim/SKILL.md) — stress-test a claim before trusting it

## Safety

- **$0 Spend Cap (`config/policy_rules.yaml`)**: External paid operations or unapproved network commits fail closed via BYOP v1 (`exit 20` escalate A5 / `exit 10` deny).
- **Sticky Taint Guard (`exit 12`)**: Untrusted external context cannot mutate L4 curated memory stores.
- **Secret Fail-Closed**: Recursive `scrubber.py` sanitization plus `gitleaks` secret scanning before any public push.
- **Defensive Only**: No offensive security tooling, no `.env` or vault exposure, data ≠ command.

## Contributing & Notices

Read [CONTRIBUTING.md](CONTRIBUTING.md) before submitting changes. Upstream skills keep their own licences — see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

## License

Original repository content (this README, `cipher/`, the 11 original skills, and `docs/`) is licensed under the MIT License — see [LICENSE](LICENSE).
