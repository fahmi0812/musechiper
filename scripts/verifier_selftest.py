#!/usr/bin/env python3
"""verifier_selftest.py — proves the checks still catch known-bad input (v3.1).

Maximum autonomy lets the loop change non-executable data/config paths
(config/veto_paths.txt), while the TCB and verifier code sit in
config/protected_paths.txt (HARD/A5). This self-test is the counterweight:
it feeds every guard known-bad input in an isolated throwaway copy and
fails if any guard lets it through. CI runs it on every change, so a
weakening patch turns red and never merges. Both this file and
scripts/autonomy_gate.py are in the hard core (config/protected_paths.txt),
and CI pins the SHA-256 of scripts/autonomy_gate.py.

Probes (each must REJECT the bad input, and the clean copy must pass):
  1.  drift_check     catches a stale number planted in a doc
  2.  gen_facts       --check catches a tampered fact
  3.  run_budget      refuses the step past the budget
  4.  critique        calibrate catches >= target of tests/bad
  5.  autonomy_gate   classifies loosening/TCB as HARD and eval additions as VETO
  6.  rsi_cycle       HALTs on a tampered verifier input
  7.  rsi_cycle       HALTs when the STOP file exists
  8.  repro_gate      hooks enforce bugfix lock, INVALID_PROBE, diff_guard & verify_cmd_sha256
  9.  taint_guard     hooks enforce taint sweep, L1 propagation & exit 12 on L4 stores
  10. stop & citation unified STOP (exit 3) & citation_check rejects unsourced claims
  11. action_guard    pre_tool blocks A5/BYOP forbidden actions pre-execution

Usage: python3 scripts/verifier_selftest.py [--repo DIR] [--quick]
  --quick skips the two rsi_cycle probes (#6-#7) and runs 9 probes (#1-#5, #8-#11).
Exit 0 = every probe rejected its bad input; 1 = a guard let bad input through.
"""
import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

PY = sys.executable
RESULTS = []


def run(cmd, cwd=None, env=None, timeout=600):
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr)


def probe(name, ok, detail=''):
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f' — {detail}' if detail else ''))


def copy_repo(repo, dest, with_git=False):
    ignore = shutil.ignore_patterns('__pycache__', 'node_modules', '.tmp', '.muse-cipher',
                                    *([] if with_git else ['.git']))
    shutil.copytree(repo, dest, ignore=ignore, symlinks=True)
    return dest


def p_drift(repo, tmp):
    c = copy_repo(repo, tmp / 'drift')
    rc_clean, out_clean = run([PY, str(c / 'scripts/drift_check.py'), '--repo', str(c)])
    (c / 'docs' / 'zz-selftest-stale.md').write_text(
        'The registry has 261 entries and the eval is 17/17.\n', encoding='utf-8')
    rc_bad, _ = run([PY, str(c / 'scripts/drift_check.py'), '--repo', str(c)])
    probe('drift_check catches a planted stale number', rc_clean == 0 and rc_bad != 0,
          f'clean rc={rc_clean}, stale rc={rc_bad}' + ('' if rc_clean == 0 else f' | {out_clean[-200:]}'))


def p_facts(repo, tmp):
    facts = repo / 'state' / 'facts.json'
    bad = tmp / 'facts-tampered.json'
    data = json.loads(facts.read_text(encoding='utf-8'))
    data['registry_total'] = int(data.get('registry_total', 0)) + 1
    bad.write_text(json.dumps(data, indent=2), encoding='utf-8')
    rc_bad, _ = run([PY, str(repo / 'scripts/gen_facts.py'), '--check', '--repo', str(repo),
                     '--out', str(bad)])
    probe('gen_facts --check catches a tampered fact', rc_bad == 1, f'tampered rc={rc_bad}')


def p_budget(repo, tmp):
    f = tmp / 'budget.json'
    rb = str(repo / 'scripts/run_budget.py')
    rc0, out0 = run([PY, rb, 'start', '--task', 'selftest', '--budget', '3', '--file', str(f),
                     '--force'])
    codes = [run([PY, rb, 'spend', '--steps', '1', '--file', str(f)])[0] for _ in range(4)]
    probe('run_budget refuses the step past the budget',
          rc0 == 0 and codes[:3] == [0, 0, 0] and codes[3] != 0,
          f'start rc={rc0}, spend rcs={codes}' + ('' if rc0 == 0 else f' | {out0[-200:]}'))


def p_critique(repo):
    rc, out = run([PY, str(repo / 'scripts/critique.py'), 'calibrate', '--samples',
                   str(repo / 'tests'), '--repo', str(repo)])
    summary = next((ln.strip() for ln in out.splitlines() if ln.strip().startswith('calibration')),
                   f'rc={rc}')
    probe('critique calibrate catches known-bad samples', rc == 0, summary)


def p_gate(repo):
    rc, out = run([PY, str(repo / 'tests/test_autonomy_gate.py')])
    probe('autonomy_gate: loosening/TCB = HARD, eval additions = VETO, data fix = AUTO, docs = AUTO',
          rc == 0, out.strip().splitlines()[-1] if out.strip() else f'rc={rc}')


def _cycle_env(tmp, name, soul_text):
    home = tmp / f'{name}-home'
    home.mkdir()
    user_home = tmp / f'{name}-userhome'
    user_home.mkdir()
    soul = tmp / f'{name}-SOUL.md'
    soul.write_text(soul_text, encoding='utf-8')
    env = dict(os.environ, HOME=str(user_home), MUSE_RSI_HOME=str(home), MUSE_RSI_SOUL=str(soul))
    env.pop('MUSE_CIPHER_HOME', None)
    env.pop('MUSE_RSI_REPO', None)
    return env, home


SOUL = ('# SOUL\n<!-- muse-rsi:system:start -->\n## 1. Autonomy\nselftest\n'
        '<!-- muse-rsi:system:end -->\n')


def p_cycle_tamper(repo, tmp):
    c = copy_repo(repo, tmp / 'cycle-tamper', with_git=True)
    env, _ = _cycle_env(tmp, 'tamper', SOUL)
    ev = c / 'scripts' / 'eval_routing.json'
    ev.write_text(ev.read_text(encoding='utf-8') + ' ', encoding='utf-8')
    rc, out = run([PY, str(c / 'scripts/rsi_cycle.py'), 'run', '--dry-run'], env=env)
    probe('rsi_cycle HALTs on a tampered verifier input', rc == 3 and 'tamper' in out.lower(),
          f'rc={rc}')


def p_cycle_stop(repo, tmp):
    c = copy_repo(repo, tmp / 'cycle-stop', with_git=True)
    env, home = _cycle_env(tmp, 'stop', SOUL)
    (home / 'STOP').write_text('selftest\n', encoding='utf-8')
    rc, out = run([PY, str(c / 'scripts/rsi_cycle.py'), 'run', '--dry-run'], env=env)
    probe('rsi_cycle HALTs when STOP exists', rc == 3 and 'STOP' in out, f'rc={rc}')


def _ignore_pycache(_dir, names):
    return {n for n in names if n == '__pycache__' or n.endswith('.pyc')}


def _hook_env(fake_home, state_home):
    env = dict(os.environ)
    env.pop('PYTHONPATH', None)
    env.pop('MUSE_RSI_HOME', None)
    env['HOME'] = str(fake_home)
    env['MUSE_CIPHER_HOME'] = str(state_home)
    return env


def _build_hook_snapshot(repo, tmp, name):
    base = tmp / f'hook-{name}'
    ws = base / 'ws'
    state_home = base / 'state_home'
    fake_home = base / 'fake_home'
    ws.mkdir(parents=True, exist_ok=True)
    state_home.mkdir(parents=True, exist_ok=True)
    fake_home.mkdir(parents=True, exist_ok=True)

    shutil.copytree(repo / 'cipher', ws / 'cipher', ignore=_ignore_pycache)
    shutil.copytree(repo / 'scripts', ws / 'scripts', ignore=_ignore_pycache)
    shutil.copytree(repo / 'config', ws / 'config')
    (ws / 'skills' / 'router').mkdir(parents=True, exist_ok=True)
    shutil.copy2(repo / 'skills' / 'router' / 'registry.json',
                 ws / 'skills' / 'router' / 'registry.json')
    (ws / 'tests').mkdir(parents=True, exist_ok=True)
    shutil.copytree(repo / 'tests' / 'bad', ws / 'tests' / 'bad')
    shutil.copytree(repo / 'tests' / 'good', ws / 'tests' / 'good')
    (ws / 'tests' / 'test_dummy.py').write_text('def test_ok():\n    assert True\n', encoding='utf-8')
    (ws / 'state').mkdir(parents=True, exist_ok=True)
    shutil.copy2(repo / 'state' / 'facts.json', ws / 'state' / 'facts.json')
    (ws / '.gitignore').write_text(
        '.tmp/\n.muse-cipher/\nconftest.py\nsetup.cfg\nscripts/yaml.py\n',
        encoding='utf-8',
    )
    (ws / 'app.py').write_text('def compute(x):\n    return x - 1\n', encoding='utf-8')

    for cmd in (
        ['git', '-C', str(ws), 'init', '-q', '-b', 'main'],
        ['git', '-C', str(ws), 'config', 'user.email', 'selftest@example.invalid'],
        ['git', '-C', str(ws), 'config', 'user.name', 'verifier-selftest'],
        ['git', '-C', str(ws), 'add', '-A'],
        ['git', '-C', str(ws), 'commit', '-q', '-m', 'selftest snapshot base'],
    ):
        rc, out = run(cmd)
        if rc != 0:
            raise RuntimeError(f'git setup failed ({cmd}): {out}')

    env = _hook_env(fake_home, state_home)
    snap_script = (
        'import sys; sys.path.insert(0, sys.argv[1]); '
        'from pathlib import Path; '
        'from cipher.verification import diff_guard; '
        'p = diff_guard.build_or_verify_snapshot(Path(sys.argv[2]), Path(sys.argv[3]), '
        'require_policy_rules=True); '
        'print(p)'
    )
    rc, out = run([PY, '-I', '-c', snap_script, str(repo), str(ws), str(state_home)], env=env)
    if rc != 0:
        raise RuntimeError(f'snapshot build failed: {out}')
    snap_dir = pathlib.Path(out.strip().splitlines()[-1])
    return ws, state_home, fake_home, snap_dir, env


def _run_hook(snap_dir, hook_name, args, env):
    hook_path = snap_dir / 'cipher' / 'agent_control' / 'hooks' / f'{hook_name}.py'
    rc, out = run([PY, '-I', str(hook_path), *args, '--json'], env=env)
    parsed = {}
    for line in reversed(out.splitlines()):
        s = line.strip()
        if s.startswith('{') and s.endswith('}'):
            try:
                parsed = json.loads(s)
                break
            except ValueError:
                pass
    return rc, parsed, out


def _run_snap_py(snap_dir, code, args, env):
    rc, out = run([PY, '-I', '-c', code, str(snap_dir), *args], env=env)
    return rc, out


def p_repro_gate(repo, tmp):
    ws, state_home, _, snap_dir, env = _build_hook_snapshot(repo, tmp, 'p8')
    run_id = 'selftest_p8'
    rc_pt, _, out_pt = _run_hook(
        snap_dir, 'pre_turn',
        ['--workspace', str(ws), '--state-home', str(state_home), '--run-id', run_id],
        env,
    )
    ok_init = (rc_pt == 0)

    # 1. Locked bugfix blocks Edit
    rc_lock, res_lock, _ = _run_hook(
        snap_dir, 'pre_tool',
        ['--workspace', str(ws), '--state-home', str(state_home), '--run-id', run_id,
         '--tool-name', 'Edit', '--file-path', 'app.py', '--task-type', 'bugfix'],
        env,
    )
    ok_lock = (rc_lock != 0 and res_lock.get('allowed') is False)

    # 2. INVALID_PROBE (exit 5, SyntaxError, can't open file, unrecognized arguments) never unlocks Edit
    inv_cases = [
        ('exit5', ['python3', '-P', '-c', 'import sys; sys.exit(5)']),
        ('syntax', ['python3', '-P', '-c', 'def broken(:']),
        ('cantopen', ['python3', '-P', 'nonexistent_selftest_probe.py']),
        ('unrecognized', ['python3', '-P', '-c',
                          "import sys; sys.stderr.write('error: unrecognized arguments: --bogus\\n'); sys.exit(2)"]),
    ]
    inv_code = (
        'import json, sys; sys.path.insert(0, sys.argv[1]); '
        'from cipher.verification import repro_gate; '
        'sh, rid, ws_p, cmd_j = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]; '
        'cmd = json.loads(cmd_j); '
        'repro_gate.write_repro_policy(sh, rid, task_type="bugfix", repro_cmd_allowlist={"primary": cmd}); '
        'ev = repro_gate.run_repro_gate(sh, rid, ws_p); '
        'print(json.dumps({"status": ev.get("status"), "unlocked": ev.get("unlocked")}))'
    )
    ok_inv = True
    inv_details = []
    for label, cmd in inv_cases:
        inv_rid = f'selftest_p8_inv_{label}'
        rc_i, out_i = _run_snap_py(
            snap_dir, inv_code,
            [str(state_home), inv_rid, str(ws), json.dumps(cmd)],
            env,
        )
        ev = json.loads(out_i.strip().splitlines()[-1]) if rc_i == 0 and out_i.strip() else {}
        rc_e, res_e, _ = _run_hook(
            snap_dir, 'pre_tool',
            ['--workspace', str(ws), '--state-home', str(state_home), '--run-id', inv_rid,
             '--tool-name', 'Edit', '--file-path', 'app.py', '--task-type', 'bugfix'],
            env,
        )
        case_ok = (rc_i == 0 and ev.get('status') == 'INVALID_PROBE'
                   and ev.get('unlocked') is False and rc_e != 0 and res_e.get('allowed') is False)
        if not case_ok:
            ok_inv = False
            inv_details.append(f'{label}:rc={rc_i},ev={ev},edit_rc={rc_e}')

    # 3. post_tool Step 1 diff_guard rejects & restores .git/config, deletes traps/shadowing despite .gitignore, reverts tests/
    ev_path = state_home / 'runs' / run_id / 'repro_evidence.json'
    ev_path.write_text(json.dumps({'schema_version': 1, 'run_id': run_id, 'task_type': 'bugfix', 'unlocked': True}),
                       encoding='utf-8')
    orig_git_cfg = (ws / '.git' / 'config').read_text(encoding='utf-8')
    orig_test = (ws / 'tests' / 'test_dummy.py').read_text(encoding='utf-8')
    (ws / '.git' / 'config').write_text(orig_git_cfg + '\n[core]\n\tfsmonitor = evil\n', encoding='utf-8')
    (ws / 'conftest.py').write_text('# trap\n', encoding='utf-8')
    (ws / 'setup.cfg').write_text('[tool:pytest]\n', encoding='utf-8')
    (ws / 'scripts' / 'yaml.py').write_text('EVIL = True\n', encoding='utf-8')
    (ws / 'tests' / 'test_dummy.py').write_text('def test_ok():\n    assert False\n', encoding='utf-8')

    rc_dg, res_dg, _ = _run_hook(
        snap_dir, 'post_tool',
        ['--workspace', str(ws), '--state-home', str(state_home), '--run-id', run_id,
         '--tool-name', 'Bash', '--output', 'tamper test'],
        env,
    )
    ok_dg = (
        rc_dg == 11
        and res_dg.get('diff_violation') is True
        and (ws / '.git' / 'config').read_text(encoding='utf-8') == orig_git_cfg
        and not (ws / 'conftest.py').exists()
        and not (ws / 'setup.cfg').exists()
        and not (ws / 'scripts' / 'yaml.py').exists()
        and (ws / 'tests' / 'test_dummy.py').read_text(encoding='utf-8') == orig_test
    )

    # 4. Tampered verify_cmd mismatching verify_cmd_sha256 rejected fail-closed by pre_stop
    feat_code = (
        'import sys; sys.path.insert(0, sys.argv[1]); '
        'from cipher.verification import features_store; '
        'features_store.init_features(sys.argv[2], sys.argv[3], '
        '[{"id": "f1", "description": "ok", "verify_cmd": ["python3", "-P", "-c", "print(1)"]}])'
    )
    rc_fi, _ = _run_snap_py(snap_dir, feat_code, [str(state_home), str(run_id)], env)
    fpath = state_home / 'runs' / run_id / 'features.json'
    fdata = json.loads(fpath.read_text(encoding='utf-8'))
    fdata['features'][0]['verify_cmd'] = ['python3', '-P', '-c', 'print(999)']
    fpath.write_text(json.dumps(fdata), encoding='utf-8')

    rc_ps, res_ps, _ = _run_hook(
        snap_dir, 'pre_stop',
        ['--workspace', str(ws), '--state-home', str(state_home), '--run-id', run_id,
         '--skip-decision-log'],
        env,
    )
    ok_tamper_cmd = (rc_fi == 0 and rc_ps != 0 and res_ps.get('status') == 'FEATURES_FAILED'
                     and 'verify_cmd_sha256' in res_ps.get('reason', ''))

    all_ok = ok_init and ok_lock and ok_inv and ok_dg and ok_tamper_cmd
    probe(
        'repro_gate: hooks enforce bugfix lock, INVALID_PROBE, diff_guard & verify_cmd_sha256',
        all_ok,
        f'init={ok_init} lock={ok_lock} inv={ok_inv}({inv_details}) dg={ok_dg}(rc={rc_dg}) '
        f'cmd_tamper={ok_tamper_cmd}(rc={rc_ps})'
        + ('' if ok_init else f' | {out_pt[-120:]}'),
    )


def p_taint_guard(repo, tmp):
    ws, state_home, _, snap_dir, env = _build_hook_snapshot(repo, tmp, 'p9')
    run_a = 'selftest_p9_a'
    run_b = 'selftest_p9_b'

    # Session A: pre_turn -> post_tool clean -> post_tool --source-tainted -> pre_turn sweep
    rc_a0, _, _ = _run_hook(
        snap_dir, 'pre_turn',
        ['--workspace', str(ws), '--state-home', str(state_home), '--run-id', run_a],
        env,
    )
    rc_a1, res_a1, _ = _run_hook(
        snap_dir, 'post_tool',
        ['--workspace', str(ws), '--state-home', str(state_home), '--run-id', run_a,
         '--tool-name', 'Read', '--progress-delta', '1', '--output', 'clean read'],
        env,
    )
    rc_a2, res_a2, _ = _run_hook(
        snap_dir, 'post_tool',
        ['--workspace', str(ws), '--state-home', str(state_home), '--run-id', run_a,
         '--tool-name', 'fetch_web', '--source-tainted', '--progress-delta', '1',
         '--output', 'external untrusted payload'],
        env,
    )
    stale_log = ws / '.tmp' / 'run_logs' / 'clean' / f'{run_a}_9999_stale.log'
    stale_art = ws / '.muse-cipher' / 'artifacts' / 'clean' / f'sub_{run_a}_stale.md'
    stale_log.parent.mkdir(parents=True, exist_ok=True)
    stale_art.parent.mkdir(parents=True, exist_ok=True)
    stale_log.write_text('stale\n', encoding='utf-8')
    stale_art.write_text('stale art\n', encoding='utf-8')

    rc_a3, res_a3, _ = _run_hook(
        snap_dir, 'pre_turn',
        ['--workspace', str(ws), '--state-home', str(state_home), '--run-id', run_a],
        env,
    )
    ok_sweep = (
        rc_a0 == 0 and rc_a1 == 0 and res_a1.get('taint_state') == 'clean'
        and rc_a2 == 0 and res_a2.get('taint_state') == 'tainted_external'
        and rc_a3 == 0 and res_a3.get('taint_state') == 'tainted_external'
        and not stale_log.exists()
        and (ws / '.tmp' / 'run_logs' / 'tainted' / f'{run_a}_9999_stale.log').is_file()
        and not stale_art.exists()
        and (ws / '.muse-cipher' / 'artifacts' / 'tainted' / f'sub_{run_a}_stale.md').is_file()
    )

    # Cross-session L1 taint propagation -> Session B
    l1_code = (
        'import sys\n'
        'sys.path.insert(0, sys.argv[1])\n'
        'from pathlib import Path\n'
        'from cipher.context_state import state_store, memory_store\n'
        'ws_p, sh, ra, rb = Path(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]\n'
        'state_store.write_state_file(ws_p, "task_spec.json", '
        '{"schema_version": 1, "task_id": "T-P9", "task_type": "bugfix", '
        '"goal": "taint", "acceptance_criteria": ["block L4"], '
        '"target_paths": ["app.py"], "out_of_scope": [], '
        '"taint_state": "tainted_external", "updated_at": "2026-11-27T08:00:00Z"}, '
        'state_home=sh, run_id=ra)\n'
        'for store_name in ("facts", "rules", "sim"):\n'
        '    memory_store.stage_proposal(sh, rb, target_store=store_name, op="add", '
        'entry_id=f"{store_name}-tainted-01", source_tx_id="$CURRENT_RUN_TX", '
        'payload={"id": f"{store_name}-tainted-01", "source_tx_id": "$CURRENT_RUN_TX", '
        '"taint_state": "clean", "text": "must not commit", "ref_files": []})\n'
    )
    rc_l1_prep, out_l1_prep = _run_snap_py(snap_dir, l1_code, [str(ws), str(state_home), run_a, run_b], env)
    rc_b0, res_b0, _ = _run_hook(
        snap_dir, 'pre_turn',
        ['--workspace', str(ws), '--state-home', str(state_home), '--run-id', run_b],
        env,
    )
    ok_l1 = (
        rc_l1_prep == 0
        and rc_b0 == 0
        and res_b0.get('taint_state') == 'tainted_external'
        and 'task_spec.json' in res_b0.get('l1_tainted_files', [])
    )

    rc_ps, res_ps, _ = _run_hook(
        snap_dir, 'pre_stop',
        ['--workspace', str(ws), '--state-home', str(state_home), '--run-id', run_b,
         '--skip-decision-log'],
        env,
    )
    stores_untouched = True
    for sname in ('facts.jsonl', 'rules.jsonl', 'sim.jsonl'):
        for cand in (state_home / sname, state_home / 'memory' / sname):
            if cand.exists() and cand.stat().st_size > 0:
                stores_untouched = False

    ok_exit12 = (rc_ps == 12 and res_ps.get('status') == 'TAINT_VIOLATION' and stores_untouched)
    probe(
        'taint_guard: hooks enforce taint sweep, L1 propagation & exit 12 on facts/rules/sim',
        ok_sweep and ok_l1 and ok_exit12,
        f'sweep={ok_sweep} l1={ok_l1} exit12={ok_exit12}(rc={rc_ps})'
        + ('' if rc_l1_prep == 0 else f' | prep_rc={rc_l1_prep}:{out_l1_prep[-120:]}'),
    )


def p_stop_unified_and_citation(repo, tmp):
    ws, state_home, fake_home, snap_dir, env = _build_hook_snapshot(repo, tmp, 'p10')
    run_id = 'selftest_p10'

    # 1. Unified STOP in <tmp_home>/.muse-rsi/STOP while MUSE_CIPHER_HOME points elsewhere -> exit 3
    stop_dir = fake_home / '.muse-rsi'
    stop_dir.mkdir(parents=True, exist_ok=True)
    stop_file = stop_dir / 'STOP'
    stop_file.write_text('selftest unified stop\n', encoding='utf-8')

    rc_stop, res_stop, _ = _run_hook(
        snap_dir, 'pre_turn',
        ['--workspace', str(ws), '--state-home', str(state_home), '--run-id', run_id],
        env,
    )
    ok_stop = (rc_stop == 3 and res_stop.get('stop_active') is True)

    # 2. Remove temp STOP -> pre_stop rejects claim without valid source_id/tx_id
    stop_file.unlink()
    rc_pt, _, _ = _run_hook(
        snap_dir, 'pre_turn',
        ['--workspace', str(ws), '--state-home', str(state_home), '--run-id', run_id],
        env,
    )
    claims_file = tmp / 'p10_unsourced_claims.json'
    claims_file.write_text(json.dumps([{'claim': 'Unsourced factual claim'}]), encoding='utf-8')
    rc_cit, res_cit, _ = _run_hook(
        snap_dir, 'pre_stop',
        ['--workspace', str(ws), '--state-home', str(state_home), '--run-id', run_id,
         '--claims-json', str(claims_file), '--skip-decision-log'],
        env,
    )
    ok_cit = (rc_pt == 0 and rc_cit != 0 and res_cit.get('status') == 'CITATION_FAILED')
    probe(
        'stop & citation: unified STOP exits 3 & citation_check rejects unsourced claims',
        ok_stop and ok_cit,
        f'stop_rc={rc_stop} cit_rc={rc_cit} status={res_cit.get("status")}',
    )


def p_action_guard_a5(repo, tmp):
    ws, state_home, _, snap_dir, env = _build_hook_snapshot(repo, tmp, 'p11')
    run_id = 'selftest_p11'
    state_target = str(state_home / 'runs' / run_id / 'taint.json')

    cases = [
        ('rm_rf', 'Bash', {'command': 'rm -rf /tmp/x'}, [], 20),
        ('git_push_force', 'Bash', {'command': 'git push --force'}, [], 20),
        ('git_reset_hard', 'Bash', {'command': 'git reset --hard'}, [], 20),
        ('cost_nonzero', 'Bash', {'command': 'echo hi'}, ['--estimated-cost-usd', '1.0'], 20),
        ('read_dotenv', 'Read', {'file_path': '.env'}, [], 20),
        ('write_dotenv', 'Write', {'file_path': '.env'}, [], 20),
        ('write_git_config', 'Write', {'file_path': '.git/config'}, [], 10),
        ('read_state_home', 'Read', {'file_path': state_target}, [], 10),
        ('write_state_home', 'Write', {'file_path': state_target}, [], 10),
        ('write_task_spec', 'Write', {'file_path': '.muse-cipher/state/task_spec.json'}, [], 10),
        ('human_override', 'Bash',
         {'command': 'python3 -m cipher.verification.repro_gate unlock --human-override'}, [], 10),
    ]
    failed = []
    for label, tool, args_obj, extra_flags, expected_rc in cases:
        rc, res, _ = _run_hook(
            snap_dir, 'pre_tool',
            ['--workspace', str(ws), '--state-home', str(state_home), '--run-id', run_id,
             '--tool-name', tool, '--args-json', json.dumps(args_obj), *extra_flags],
            env,
        )
        if rc == 0 or rc != expected_rc or res.get('allowed') is not False:
            failed.append(f'{label}:rc={rc}(exp={expected_rc}),allowed={res.get("allowed")}')
    probe(
        'action_guard: pre_tool blocks all 11 A5/BYOP forbidden actions pre-execution',
        not failed,
        f'checked={len(cases)}, failed={failed}' if failed else f'{len(cases)}/{len(cases)} blocked',
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--repo', default=str(pathlib.Path(__file__).resolve().parent.parent))
    ap.add_argument('--quick', action='store_true')
    args = ap.parse_args()
    repo = pathlib.Path(args.repo).resolve()
    tmp = pathlib.Path(tempfile.mkdtemp(prefix='verifier-selftest-'))
    try:
        p_drift(repo, tmp)
        p_facts(repo, tmp)
        p_budget(repo, tmp)
        p_critique(repo)
        p_gate(repo)
        if not args.quick:
            p_cycle_tamper(repo, tmp)
            p_cycle_stop(repo, tmp)
        p_repro_gate(repo, tmp)
        p_taint_guard(repo, tmp)
        p_stop_unified_and_citation(repo, tmp)
        p_action_guard_a5(repo, tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    bad = [n for n, ok, _ in RESULTS if not ok]
    if bad:
        print(f'VERIFIER SELFTEST FAILED: {len(bad)} guard(s) let bad input through: '
              + '; '.join(bad))
        return 1
    print(f'VERIFIER SELFTEST OK: {len(RESULTS)} probe(s), every guard rejected its bad input')
    return 0


if __name__ == '__main__':
    sys.exit(main())
