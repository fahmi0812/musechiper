#!/usr/bin/env python3
"""decision_log.py — decision.tsv v3 for the muse-rsi Loop Engine (v3.0 G1).

One row per RSI cycle (not per ad-hoc decision). Schema v3 (29 columns:
23 v2 columns + 6 cipher telemetry columns):

  run_id, started_at, ended_at, state_reached, axis_target, hypothesis,
  action_class, critique_tier, checker_cmd, commit_before, commit_after,
  C_before, C_after, K_before, K_after, eval_manifest_sha256,
  heldout_score, critic_verdicts, outcome, budget_steps, budget_minutes,
  budget_usd, note, verification_scope, tier_used, sidechat_count,
  abstained, false_abstention, false_edit

  outcome: accepted | reverted | escalated | empty | halted
  A green cycle = outcome accepted or empty + T1 green + no HALT.
  The "3 consecutive green cycles" gate is computed from this file.

Files are per-agent runtime data, NOT repo content — never commit them:
  $STATE_HOME/decision.tsv   — one row per cycle (v3 header)
  $STATE_HOME/usage.tsv      — per-run usage (unchanged from v1)

Back-compat: `report` and `green-streak` read both v2 (23-column) and v3
(29-column) files (`report` also reads legacy v1 8-column files). New rows
are always written with the v3 header. `migrate --to v3` uses atomic
`os.replace` with immutable backups `decision.v1.bak.tsv` / `decision.v2.bak.tsv`
(chaining v1 -> v2 -> v3 automatically, idempotent no-op on v3).

Usage:
  python3 scripts/decision_log.py cycle --run-id R --started-at ISO
      [--ended-at ISO] [--state-reached VERIFY] [--axis-target C|K]
      [--hypothesis H] [--action-class A0..A5] [--critique-tier T0..T4]
      [--checker-cmd CMD] [--commit-before SHA] [--commit-after SHA]
      [--C-before X] [--C-after X] [--K-before X] [--K-after X]
      [--eval-manifest-sha256 HEX] [--heldout-score S]
      [--critic-verdicts V] [--outcome accepted|reverted|escalated|empty|halted]
      [--budget-steps N] [--budget-minutes N] [--budget-usd 0] [--note N]
      [--verification-scope verified-local|verified-local-fast|verified-live|contract-replay|unverified|abstained]
      [--tier-used R0|R1|R2|unknown] [--sidechat-count N]
      [--abstained 0|1] [--false-abstention true|false|n/a|unknown]
      [--false-edit true|false|n/a|unknown] [--file PATH]
  python3 scripts/decision_log.py report [--file PATH] [--n N]
  python3 scripts/decision_log.py green-streak [--file PATH]
  python3 scripts/decision_log.py migrate [--to v3|v2] [--file PATH] [--out PATH]
  python3 scripts/decision_log.py usage --task T ...   (v1, unchanged)
  python3 scripts/decision_log.py log --task T ...     (v1, deprecated;
      kept so old callers do not break; writes to a legacy file only)
"""
import argparse
from contextlib import contextmanager
import datetime
import fcntl
import os
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
try:
    from cipher.context_state.home_resolver import resolve_state_home
except ImportError:
    def resolve_state_home(env=None):
        environ = os.environ if env is None else env
        for var in ('MUSE_CIPHER_HOME', 'MUSE_RSI_HOME'):
            val = environ.get(var, '')
            if isinstance(val, str) and val.strip():
                return pathlib.Path(val.strip()).expanduser()
        return pathlib.Path.home() / '.muse-rsi'

try:
    from cipher.action_interface.scrubber import scrub_text as _scrub_text
except ImportError:
    def _scrub_text(text):
        return '' if text is None else str(text)

try:
    from cipher.context_state.io_safe import sidecar_lock as _sidecar_lock
except ImportError:
    @contextmanager
    def _sidecar_lock(target_path):
        target = pathlib.Path(target_path)
        lock_path = target if target.name.endswith('.lock') else pathlib.Path(f'{target}.lock')
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield lock_path
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _default_dir():
    return resolve_state_home()


DEFAULT_DIR = _default_dir()

# v2 schema — 23 columns (historical).
COLUMNS_V2 = [
    'run_id', 'started_at', 'ended_at', 'state_reached', 'axis_target',
    'hypothesis', 'action_class', 'critique_tier', 'checker_cmd',
    'commit_before', 'commit_after', 'C_before', 'C_after', 'K_before',
    'K_after', 'eval_manifest_sha256', 'heldout_score', 'critic_verdicts',
    'outcome', 'budget_steps', 'budget_minutes', 'budget_usd', 'note',
]
# v3 schema — 29 columns (23 v2 + 6 telemetry columns).
COLUMNS_V3_EXTRA = [
    'verification_scope', 'tier_used', 'sidechat_count',
    'abstained', 'false_abstention', 'false_edit',
]
COLUMNS_V3 = COLUMNS_V2 + COLUMNS_V3_EXTRA

V3_BACKFILL_DEFAULTS = {
    'verification_scope': 'unverified',
    'tier_used': 'unknown',
    'sidechat_count': '0',
    'abstained': '0',
    'false_abstention': 'n/a',
    'false_edit': 'n/a',
}

OUTCOMES_V2 = {'accepted', 'reverted', 'escalated', 'empty', 'halted'}
ACTION_CLASSES = {'A0', 'A1', 'A2', 'A3', 'A4', 'A5', ''}
CRITIQUE_TIERS = {'T0', 'T1', 'T2', 'T3', 'T4', ''}
AXES = {'C', 'K', ''}
VERIFICATION_SCOPES = {
    'verified-local', 'verified-local-fast', 'verified-live',
    'contract-replay', 'unverified', 'abstained',
}
TIERS_USED = {'R0', 'R1', 'R2', 'unknown'}
ABSTAINED_VALUES = {'0', '1'}
FALSE_FLAG_VALUES = {'true', 'false', 'n/a', 'unknown'}

# v1 schema — kept for reading/migrating old files only.
COLUMNS_V1 = [
    'timestamp', 'task', 'decision', 'options_considered', 'evidence',
    'outcome', 'confidence', 'reversible',
]
USAGE_COLUMNS = ['timestamp', 'task', 'router_top3', 'result', 'notes']
OUTCOMES_V1 = {'pending', 'succeeded', 'failed', 'rolled-back'}

_CLEAN_CTRL_RE = re.compile(r'[\t\r\n\x00\u2028\u2029]')


def _clean(value):
    """One TSV row must stay one line: scrub secrets, strip control & line-sep chars."""
    s = '' if value is None else str(value)
    s = _scrub_text(s)
    s = _CLEAN_CTRL_RE.sub(' ', s)
    return s.strip()


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')


def _write_append_unlocked(path, columns, row):
    path.parent.mkdir(parents=True, exist_ok=True)
    write_header = not path.exists() or path.stat().st_size == 0
    with path.open('a', encoding='utf-8') as f:
        if write_header:
            f.write('\t'.join(columns) + '\n')
        f.write('\t'.join(_clean(row.get(c, '')) for c in columns) + '\n')
        f.flush()
        os.fsync(f.fileno())
    return path


def _append(path, columns, row):
    path.parent.mkdir(parents=True, exist_ok=True)
    with _sidecar_lock(path):
        return _write_append_unlocked(path, columns, row)


def _read_rows(path):
    """Read a decision.tsv (v1, v2, or v3) -> (columns, [row-dict, ...])."""
    if not path.exists():
        return None, []
    lines = [l for l in path.read_text(encoding='utf-8').splitlines() if l.strip()]
    if not lines:
        return None, []
    columns = lines[0].split('\t')
    rows = []
    for line in lines[1:]:
        cells = line.split('\t')
        cells += [''] * max(0, len(columns) - len(cells))
        rows.append(dict(zip(columns, cells)))
    return columns, rows


def _schema_version(columns):
    """Return 'v1' (8 cols), 'v2' (23 cols), 'v3' (29 cols), or 'unknown'."""
    if not columns:
        return 'unknown'
    cols = list(columns)
    if cols == COLUMNS_V3:
        return 'v3'
    if cols == COLUMNS_V2:
        return 'v2'
    if cols == COLUMNS_V1:
        return 'v1'
    return 'unknown'


def cmd_cycle(args):
    """Append one v3 cycle row. Refuses to append to a non-v3 header file."""
    if args.outcome not in OUTCOMES_V2:
        print(f'error: --outcome must be one of {sorted(OUTCOMES_V2)}', file=sys.stderr)
        return 2
    if args.action_class not in ACTION_CLASSES:
        print('error: --action-class must be one of A0..A5', file=sys.stderr)
        return 2
    if args.critique_tier not in CRITIQUE_TIERS:
        print('error: --critique-tier must be one of T0..T4', file=sys.stderr)
        return 2
    if args.axis_target not in AXES:
        print('error: --axis-target must be C or K', file=sys.stderr)
        return 2

    verification_scope = getattr(args, 'verification_scope', V3_BACKFILL_DEFAULTS['verification_scope'])
    if verification_scope not in VERIFICATION_SCOPES:
        print(
            f'error: --verification-scope must be one of {sorted(VERIFICATION_SCOPES)}',
            file=sys.stderr,
        )
        return 2

    tier_used = getattr(args, 'tier_used', V3_BACKFILL_DEFAULTS['tier_used'])
    if tier_used not in TIERS_USED:
        print(f'error: --tier-used must be one of {sorted(TIERS_USED)}', file=sys.stderr)
        return 2

    raw_sidechat = getattr(args, 'sidechat_count', V3_BACKFILL_DEFAULTS['sidechat_count'])
    sc_str = '' if raw_sidechat is None else str(raw_sidechat).strip()
    if not re.fullmatch(r'[0-9]+', sc_str):
        print('error: --sidechat-count must be an integer >= 0', file=sys.stderr)
        return 2
    sidechat_count = str(int(sc_str))

    abstained = getattr(args, 'abstained', V3_BACKFILL_DEFAULTS['abstained'])
    if abstained not in ABSTAINED_VALUES:
        print('error: --abstained must be 0 or 1', file=sys.stderr)
        return 2

    false_abstention = getattr(args, 'false_abstention', V3_BACKFILL_DEFAULTS['false_abstention'])
    if false_abstention not in FALSE_FLAG_VALUES:
        print(
            f'error: --false-abstention must be one of {sorted(FALSE_FLAG_VALUES)}',
            file=sys.stderr,
        )
        return 2

    false_edit = getattr(args, 'false_edit', V3_BACKFILL_DEFAULTS['false_edit'])
    if false_edit not in FALSE_FLAG_VALUES:
        print(
            f'error: --false-edit must be one of {sorted(FALSE_FLAG_VALUES)}',
            file=sys.stderr,
        )
        return 2

    path = pathlib.Path(args.file) if args.file else _default_dir() / 'decision.tsv'
    row = {
        'run_id': args.run_id,
        'started_at': args.started_at or _now(),
        'ended_at': args.ended_at or _now(),
        'state_reached': args.state_reached,
        'axis_target': args.axis_target,
        'hypothesis': args.hypothesis,
        'action_class': args.action_class,
        'critique_tier': args.critique_tier,
        'checker_cmd': args.checker_cmd,
        'commit_before': args.commit_before,
        'commit_after': args.commit_after,
        'C_before': args.C_before,
        'C_after': args.C_after,
        'K_before': args.K_before,
        'K_after': args.K_after,
        'eval_manifest_sha256': args.eval_manifest_sha256,
        'heldout_score': args.heldout_score,
        'critic_verdicts': args.critic_verdicts,
        'outcome': args.outcome,
        'budget_steps': args.budget_steps,
        'budget_minutes': args.budget_minutes,
        'budget_usd': args.budget_usd,
        'note': args.note,
        'verification_scope': verification_scope,
        'tier_used': tier_used,
        'sidechat_count': sidechat_count,
        'abstained': abstained,
        'false_abstention': false_abstention,
        'false_edit': false_edit,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with _sidecar_lock(path):
        if path.exists() and path.stat().st_size > 0:
            columns, _ = _read_rows(path)
            ver = _schema_version(columns)
            if ver != 'v3':
                print(
                    f'error: {path} has a {ver} header — run `migrate --to v3` first, '
                    f'never mix schemas in one file',
                    file=sys.stderr,
                )
                return 2
        _write_append_unlocked(path, COLUMNS_V3, row)
    print(f'logged cycle {args.run_id} ({args.outcome}) to {path}')
    return 0


def cmd_report(args):
    path = pathlib.Path(args.file) if args.file else _default_dir() / 'decision.tsv'
    columns, rows = _read_rows(path)
    if columns is None:
        print('no decisions logged yet')
        return 0
    ver = _schema_version(columns)
    schema = ver if ver in ('v2', 'v3') else ('v1 (legacy)' if ver == 'v1' else 'unknown')
    print(f'decision log: {path}  schema={schema}  rows={len(rows)}')
    counts = {}
    for r in rows:
        counts[r.get('outcome', '?')] = counts.get(r.get('outcome', '?'), 0) + 1
    for outcome in sorted(counts):
        print(f'  {outcome}: {counts[outcome]}')
    bad = [r for r in rows if r.get('outcome') in ('failed', 'rolled-back',
                                                   'reverted', 'halted', 'escalated')]
    if bad:
        print(f'recent problem rows ({min(args.n, len(bad))} of {len(bad)}):')
        for r in bad[-args.n:]:
            key = r.get('run_id') or r.get('timestamp', '?')
            print(f"  {key} | {r.get('outcome', '?')} | "
                  f"{(r.get('note') or r.get('decision') or '')[:70]}")
    return 0


def cmd_green_streak(args):
    """Count consecutive green cycles from the tail (accepted|empty)."""
    path = pathlib.Path(args.file) if args.file else _default_dir() / 'decision.tsv'
    columns, rows = _read_rows(path)
    ver = _schema_version(columns)
    if columns is None or ver not in ('v2', 'v3'):
        print('green streak: 0 (no v2/v3 decision log yet)')
        return 0
    streak = 0
    for r in reversed(rows):
        if r.get('outcome') in ('accepted', 'empty'):
            streak += 1
        else:
            break
    print(f'green streak: {streak} consecutive green cycle(s) '
          f'({"PASS" if streak >= 3 else "need 3 for the G1 gate"})')
    return 0 if streak >= 3 else 1


def _v1_row_to_v2(r):
    return {
        'run_id': '',
        'started_at': r.get('timestamp', ''),
        'ended_at': r.get('timestamp', ''),
        'state_reached': '',
        'axis_target': '',
        'hypothesis': r.get('task', ''),
        'action_class': '',
        'critique_tier': '',
        'checker_cmd': '',
        'commit_before': '',
        'commit_after': '',
        'C_before': '', 'C_after': '', 'K_before': '', 'K_after': '',
        'eval_manifest_sha256': '',
        'heldout_score': '',
        'critic_verdicts': '',
        'outcome': {'succeeded': 'accepted', 'failed': 'reverted',
                    'rolled-back': 'reverted',
                    'pending': 'escalated'}.get(r.get('outcome', ''), ''),
        'budget_steps': '', 'budget_minutes': '', 'budget_usd': '',
        'note': f"migrated from v1: decision={r.get('decision', '')} "
                f"evidence={r.get('evidence', '')} "
                f"confidence={r.get('confidence', '')}",
    }


def _v2_row_to_v3(r):
    v3 = {c: r.get(c, '') for c in COLUMNS_V2}
    for k, default_val in V3_BACKFILL_DEFAULTS.items():
        v3[k] = default_val
    return v3


def _atomic_write_v3(src, rows):
    tmp_path = src.with_name(f'{src.name}.v3.tmp.{os.getpid()}')
    try:
        with tmp_path.open('w', encoding='utf-8') as f:
            f.write('\t'.join(COLUMNS_V3) + '\n')
            for r in rows:
                f.write('\t'.join(_clean(r.get(c, '')) for c in COLUMNS_V3) + '\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, src)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def cmd_migrate(args):
    """Migrate decision.tsv: --to v3 (atomic in-place + immutable backup) or --to v2."""
    target_version = getattr(args, 'to', 'v3') or 'v3'
    src = pathlib.Path(args.file) if args.file else _default_dir() / 'decision.tsv'

    if target_version == 'v2':
        columns, rows = _read_rows(src)
        if columns is None:
            print(f'error: no file at {src}', file=sys.stderr)
            return 2
        ver = _schema_version(columns)
        if ver in ('v2', 'v3'):
            print(f'{src} is already {ver} — nothing to migrate')
            return 0
        if ver != 'v1':
            print(f'error: {src} has unrecognized header — refusing to migrate', file=sys.stderr)
            return 2
        out = pathlib.Path(args.out) if args.out else src.with_name(src.stem + '.v2.tsv')
        if out.exists():
            print(f'error: {out} already exists — refusing to overwrite', file=sys.stderr)
            return 2
        with out.open('w', encoding='utf-8') as f:
            f.write('\t'.join(COLUMNS_V2) + '\n')
            for r in rows:
                v2 = _v1_row_to_v2(r)
                f.write('\t'.join(_clean(v2.get(c, '')) for c in COLUMNS_V2) + '\n')
        print(f'migrated {len(rows)} row(s): {src} -> {out} (original untouched)')
        return 0

    if target_version != 'v3':
        print(f'error: --to must be v2 or v3 (got {target_version!r})', file=sys.stderr)
        return 2

    src.parent.mkdir(parents=True, exist_ok=True)
    with _sidecar_lock(src):
        if not src.exists() or src.stat().st_size == 0:
            _atomic_write_v3(src, [])
            print(f'initialized empty v3 decision log at {src}')
            return 0
        columns, rows = _read_rows(src)
        ver = _schema_version(columns)
        if ver == 'v3':
            print(f'{src} is already v3 — nothing to migrate')
            return 0
        if ver not in ('v1', 'v2'):
            print(f'error: {src} has unrecognized header — refusing to migrate', file=sys.stderr)
            return 2
        bak_path = src.with_name(f'{src.stem}.{ver}.bak{src.suffix or ".tsv"}')
        if not bak_path.exists():
            raw_bytes = src.read_bytes()
            bak_tmp = src.with_name(f'{bak_path.name}.tmp.{os.getpid()}')
            try:
                with bak_tmp.open('wb') as bf:
                    bf.write(raw_bytes)
                    bf.flush()
                    os.fsync(bf.fileno())
                os.replace(bak_tmp, bak_path)
            except BaseException:
                bak_tmp.unlink(missing_ok=True)
                raise
        if ver == 'v1':
            v3_rows = [_v2_row_to_v3(_v1_row_to_v2(r)) for r in rows]
        else:
            v3_rows = [_v2_row_to_v3(r) for r in rows]
        _atomic_write_v3(src, v3_rows)
        print(f'migrated {len(v3_rows)} row(s) from {ver} to v3 in {src} (backup: {bak_path})')
        return 0


def cmd_usage(args):
    path = pathlib.Path(args.file) if args.file else _default_dir() / 'usage.tsv'
    _append(path, USAGE_COLUMNS, {
        'timestamp': _now(),
        'task': args.task,
        'router_top3': args.router_top3,
        'result': args.result,
        'notes': args.notes,
    })
    print(f'logged usage to {path}')
    return 0


def cmd_log(args):
    """v1 `log` — deprecated. Writes to a legacy file, never to decision.tsv v3."""
    print('warning: `log` is the v1 API and is deprecated; use `cycle` for '
          'Loop Engine rows. Writing to legacy-decision.tsv instead of '
          'decision.tsv so the v3 schema is never mixed.', file=sys.stderr)
    if args.outcome not in OUTCOMES_V1:
        print(f'error: --outcome must be one of {sorted(OUTCOMES_V1)}', file=sys.stderr)
        return 2
    path = pathlib.Path(args.file) if args.file else _default_dir() / 'legacy-decision.tsv'
    _append(path, COLUMNS_V1, {
        'timestamp': _now(),
        'task': args.task,
        'decision': args.decision,
        'options_considered': args.options,
        'evidence': args.evidence,
        'outcome': args.outcome,
        'confidence': args.confidence,
        'reversible': args.reversible,
    })
    print(f'logged legacy decision to {path}')
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    sub = ap.add_subparsers(dest='command', required=True)

    p = sub.add_parser('cycle', help='append one v3 cycle row')
    p.add_argument('--run-id', required=True)
    p.add_argument('--started-at', default='')
    p.add_argument('--ended-at', default='')
    p.add_argument('--state-reached', default='')
    p.add_argument('--axis-target', default='', choices=['C', 'K', ''])
    p.add_argument('--hypothesis', default='')
    p.add_argument('--action-class', default='', choices=['A0', 'A1', 'A2', 'A3', 'A4', 'A5', ''])
    p.add_argument('--critique-tier', default='', choices=['T0', 'T1', 'T2', 'T3', 'T4', ''])
    p.add_argument('--checker-cmd', default='')
    p.add_argument('--commit-before', default='')
    p.add_argument('--commit-after', default='')
    p.add_argument('--C-before', default='')
    p.add_argument('--C-after', default='')
    p.add_argument('--K-before', default='')
    p.add_argument('--K-after', default='')
    p.add_argument('--eval-manifest-sha256', default='')
    p.add_argument('--heldout-score', default='')
    p.add_argument('--critic-verdicts', default='')
    p.add_argument('--outcome', default='empty',
                   choices=sorted(OUTCOMES_V2))
    p.add_argument('--budget-steps', default='')
    p.add_argument('--budget-minutes', default='')
    p.add_argument('--budget-usd', default='0')
    p.add_argument('--note', default='')
    p.add_argument('--verification-scope',
                   default=V3_BACKFILL_DEFAULTS['verification_scope'],
                   choices=sorted(VERIFICATION_SCOPES))
    p.add_argument('--tier-used',
                   default=V3_BACKFILL_DEFAULTS['tier_used'],
                   choices=sorted(TIERS_USED))
    p.add_argument('--sidechat-count',
                   default=V3_BACKFILL_DEFAULTS['sidechat_count'])
    p.add_argument('--abstained',
                   default=V3_BACKFILL_DEFAULTS['abstained'],
                   choices=sorted(ABSTAINED_VALUES))
    p.add_argument('--false-abstention',
                   default=V3_BACKFILL_DEFAULTS['false_abstention'],
                   choices=sorted(FALSE_FLAG_VALUES))
    p.add_argument('--false-edit',
                   default=V3_BACKFILL_DEFAULTS['false_edit'],
                   choices=sorted(FALSE_FLAG_VALUES))
    p.add_argument('--file', default=None)
    p.set_defaults(func=cmd_cycle)

    p = sub.add_parser('report', help='summarise the decision log (v1, v2, or v3)')
    p.add_argument('--file', default=None)
    p.add_argument('--n', type=int, default=5)
    p.set_defaults(func=cmd_report)

    p = sub.add_parser('green-streak', help='consecutive green cycles (exit 0 iff >=3)')
    p.add_argument('--file', default=None)
    p.set_defaults(func=cmd_green_streak)

    p = sub.add_parser('migrate', help='migrate decision.tsv (--to v3 atomic in-place, or --to v2 copy)')
    p.add_argument('--to', default='v3', choices=['v2', 'v3'])
    p.add_argument('--file', default=None)
    p.add_argument('--out', default=None)
    p.set_defaults(func=cmd_migrate)

    p = sub.add_parser('usage', help='append one usage row (v1, unchanged)')
    p.add_argument('--task', required=True)
    p.add_argument('--router-top3', default='')
    p.add_argument('--result', default='')
    p.add_argument('--notes', default='')
    p.add_argument('--file', default=None)
    p.set_defaults(func=cmd_usage)

    p = sub.add_parser('log', help='DEPRECATED v1 decision log')
    p.add_argument('--task', required=True)
    p.add_argument('--decision', required=True)
    p.add_argument('--options', default='')
    p.add_argument('--evidence', default='')
    p.add_argument('--outcome', default='pending', choices=sorted(OUTCOMES_V1))
    p.add_argument('--confidence', default='')
    p.add_argument('--reversible', default='yes', choices=['yes', 'no'])
    p.add_argument('--file', default=None)
    p.set_defaults(func=cmd_log)

    args = ap.parse_args()
    return args.func(args)


if __name__ == '__main__':
    sys.exit(main())
