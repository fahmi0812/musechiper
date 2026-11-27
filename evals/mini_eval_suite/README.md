# Muse Cipher Mini Eval Suite

Dual-mode behavioral and harness-contract evaluation suite (`--mode replay` for deterministic `$0` CI verification, `--mode live` for local on-demand model evaluation).

## Structure
- `cases/e*.json`: Auto-discovered scenario definitions (`scripts/run_mini_eval.py`).
- Phase 1 scenarios: `e01`, `e02`, `e03`, `e05`, `e08`.

## Safety Notes
- Replay mode verifies harness contracts deterministically and reports `false_edit: "n/a"` and `false_abstention: "n/a"`.
- Case fixtures and tests must never store raw secret literals; synthetic secrets are assembled dynamically at runtime inside isolated temporary directories outside the repository.
