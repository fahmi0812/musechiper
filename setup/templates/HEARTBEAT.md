# HEARTBEAT.md

_Recurring checks for your heartbeat worker. Add one per line, and the next tick picks them up._

- system-health: STOP file absent (`python3 scripts/stop_cycle.py --status`), `drift_check.py` green, and deterministic `dreaming_cron` ready.
- muse-rsi: remote HEAD matches the numbers in state/facts.json and CI on main is green.
- drift_check: 0 number mismatches between scenes, MEMORY.md, and the repo (run scripts/drift_check.py).
