<p align="center">
  <img src="assets/logo.png" width="200" alt="Muse Cipher v1.0 mascot">
</p>

<h1 align="center">Muse Cipher v1.0</h1>

<p align="center"><strong>$0 Spend Cap Verified Agent Harness</strong><br>Host-enforced L1–L4 memory isolation, Sticky Taint Guard (<code>exit 12</code>), Bubblewrap (<code>bwrap</code>) Repro Gate, BYOP v1 pre-tool policy, and a 248-entry skill router verified across 11/11 checks.</p>

<p align="center">
  <a href="https://github.com/fahmi0812/Muse-Chiper">https://github.com/fahmi0812/Muse-Chiper</a>
</p>

> **Ringkasan Bahasa Indonesia:** **Muse Cipher v1.0** adalah *Verified Agent Harness* dengan batas biaya `$0` (*$0 Spend Cap*) yang menegakkan isolasi memori 4 lapisan (`L1`–`L4` di `cipher/`), *Sticky Taint Guard* (`exit 12`), *Repro Gate* berbasis `bwrap`, kebijakan *BYOP v1* pra-eksekusi, *Mini Eval Suite* (`10/10`), *Verifier Selftest* (`11` probe), serta router skill terverifikasi (`248` entri: `98` terdaftar + `11` orisinal + `139` referensi Lumitome; `130/130` top-3, `114/114` top-1, `8/8` canary).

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
git clone https://github.com/fahmi0812/Muse-Chiper.git
cd Muse-Chiper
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
