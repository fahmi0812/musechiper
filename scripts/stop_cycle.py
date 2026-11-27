#!/usr/bin/env python3
"""stop_cycle.py — HUMAN-ONLY STOP writer/status/clear for muse-rsi / Muse Cipher.

Writes $STATE_HOME/STOP so the next cycle transition HALTs. Only
Fahmi can lift it (remove the file or run `--clear`).

Directives isolation (Fahmi, 22 Nov 2026): this writer lives OUTSIDE
scripts/rsi_cycle.py on purpose. The cron cycle has READ-ONLY
access to directives.yaml and the STOP file and must never write
either of them — no prompt injection or accidental edit inside an
autonomous cycle can change what the loop obeys. Never invoke this
script from a cron job, a cycle, or any automated loop. Run it by
hand, as Fahmi, when a HALT is wanted.

Usage:
  python3 scripts/stop_cycle.py --reason "why"
  python3 scripts/stop_cycle.py --status
  python3 scripts/stop_cycle.py --clear
"""
import argparse
import datetime
import os
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
try:
    from cipher.context_state.home_resolver import (
        all_state_homes,
        directives_files_to_check,
        resolve_state_home,
        stop_files_to_check,
    )
except ImportError:
    def resolve_state_home(env=None):
        environ = os.environ if env is None else env
        for var in ('MUSE_CIPHER_HOME', 'MUSE_RSI_HOME'):
            val = environ.get(var, '')
            if isinstance(val, str) and val.strip():
                return pathlib.Path(val.strip()).expanduser()
        return pathlib.Path.home() / '.muse-rsi'

    def all_state_homes(env=None):
        environ = os.environ if env is None else env
        candidates = [resolve_state_home(environ)]
        muse_rsi_raw = environ.get('MUSE_RSI_HOME', '')
        if isinstance(muse_rsi_raw, str) and muse_rsi_raw.strip():
            candidates.append(pathlib.Path(muse_rsi_raw.strip()).expanduser())
        candidates.append(pathlib.Path.home() / '.muse-rsi')
        seen = set()
        out = []
        for cand in candidates:
            norm = os.path.normpath(os.path.abspath(str(cand)))
            if norm not in seen:
                seen.add(norm)
                out.append(cand)
        return out

    def stop_files_to_check(env=None):
        return [home / 'STOP' for home in all_state_homes(env)]

    def directives_files_to_check(env=None):
        return [home / 'directives.yaml' for home in all_state_homes(env)]


def _parse_directives_fallback(text):
    entries = []
    current = None
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith('#') or stripped in ('---', '...', 'directives:', '[]'):
            continue
        if stripped.startswith('- '):
            if current is not None:
                entries.append(current)
            current = {}
            rest = stripped[2:].strip()
            if rest.startswith('{') and rest.endswith('}'):
                for part in rest[1:-1].split(','):
                    if ':' in part:
                        k, v = part.split(':', 1)
                        current[k.strip()] = v.strip().strip('"\'')
            elif ':' in rest:
                k, v = rest.split(':', 1)
                current[k.strip()] = v.strip().strip('"\'')
        elif stripped == '-':
            if current is not None:
                entries.append(current)
            current = {}
        elif ':' in stripped and current is not None:
            k, v = stripped.split(':', 1)
            current[k.strip()] = v.strip().strip('"\'')
    if current is not None:
        entries.append(current)
    return entries


def _active_directive_stops(dir_path):
    if not dir_path.is_file():
        return []
    try:
        text = dir_path.read_text(encoding='utf-8')
    except OSError:
        return []
    entries = []
    try:
        import yaml
        loaded = yaml.safe_load(text)
        if isinstance(loaded, dict) and isinstance(loaded.get('directives'), list):
            entries = [e for e in loaded['directives'] if isinstance(e, dict)]
        elif isinstance(loaded, list):
            entries = [e for e in loaded if isinstance(e, dict)]
    except ImportError:
        entries = _parse_directives_fallback(text)
    except Exception:
        entries = []
    hits = []
    for e in entries:
        if not isinstance(e, dict):
            continue
        if str(e.get('status', '')).strip().lower() == 'active':
            directive = str(e.get('directive', '')).strip().upper()
            if directive.startswith('STOP'):
                hits.append(str(e.get('id', '?')))
    return hits


def cmd_status():
    stop_paths = stop_files_to_check()
    dir_paths = directives_files_to_check()
    any_active = False
    print(f'Resolved primary state home: {resolve_state_home()}')
    for stop_path, dir_path in zip(stop_paths, dir_paths):
        stop_exists = stop_path.exists()
        dir_hits = _active_directive_stops(dir_path)
        if stop_exists or dir_hits:
            any_active = True
        stop_state = 'ACTIVE' if stop_exists else 'absent'
        dir_state = f'ACTIVE ({", ".join(dir_hits)})' if dir_hits else 'none'
        print(f'  {stop_path.parent}: STOP={stop_state} ({stop_path}), directives_STOP={dir_state}')
    print(f'Overall STOP status: {"ACTIVE" if any_active else "CLEAR"}')
    return 0


def cmd_clear():
    cleared = []
    absent = []
    for stop_path in stop_files_to_check():
        if stop_path.exists():
            stop_path.unlink()
            cleared.append(stop_path)
        else:
            absent.append(stop_path)
    if cleared:
        print('Cleared STOP file(s):')
        for p in cleared:
            print(f'  removed: {p}')
    else:
        print('No STOP files found to clear across resolved locations:')
        for p in absent:
            print(f'  absent: {p}')
    for dir_path in directives_files_to_check():
        hits = _active_directive_stops(dir_path)
        if hits:
            print(f'Note: active STOP entry remains in {dir_path} ({", ".join(hits)}) — edit manually to clear.')
    return 0


def main():
    ap = argparse.ArgumentParser(description='Write, inspect, or clear the STOP file (human-only)')
    ap.add_argument('--reason', default='manual halt')
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument('--status', action='store_true',
                      help='check and report STOP status across all resolved state homes')
    mode.add_argument('--clear', action='store_true',
                      help='remove STOP files across all resolved state homes')
    args = ap.parse_args()
    if args.status:
        return cmd_status()
    if args.clear:
        return cmd_clear()
    home = resolve_state_home()
    home.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
    (home / 'STOP').write_text(f'{now} {args.reason}\n', encoding='utf-8')
    print(f'STOP written to {home / "STOP"}: {args.reason}')
    print('The next cycle transition will HALT. Only Fahmi can lift it '
          '(remove the file or run --clear).')
    return 0


if __name__ == '__main__':
    sys.exit(main())
