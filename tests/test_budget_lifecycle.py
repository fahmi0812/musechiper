#!/usr/bin/env python3
"""Regression test: the Loop Engine must close the run_budget.py budget
at the end of every cycle (2026-11-27).

Bug: rsi_cycle.py started a budget in PRECHECK but never called
`run_budget.py close`. run_budget.py start refuses to overwrite an
active budget (exit 3), so every cycle after the first fell back to
the internal counter — the externally enforced 40-step / 45-min / $0
budget silently stopped working. decision.tsv 2026-11-23..26 shows
"budget via internal counter (run_budget.py start failed)" and
~/.muse-rsi/budget.json still held the 23 Nov cycle's active budget.

Run: python3 tests/test_budget_lifecycle.py
"""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _run(cmd, cwd=None, env=None):
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=120)
    return r.returncode, r.stdout + r.stderr


def _ignore_pycache(_dir, names):
    return {n for n in names if n == '__pycache__' or n.endswith('.pyc')}


class BudgetLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix='budget-lifecycle-'))
        # Sandbox repo: git + full snapshot manifest assets required by rsi_cycle + hooks.
        self.repo = self.tmp / 'repo'
        (self.repo / 'scripts').mkdir(parents=True)
        (self.repo / 'config').mkdir()
        (self.repo / 'skills' / 'router').mkdir(parents=True)
        (self.repo / 'tests').mkdir()
        (self.repo / 'state').mkdir()

        shutil.copytree(ROOT / 'cipher', self.repo / 'cipher', ignore=_ignore_pycache)
        for name in (
            'rsi_cycle.py', 'run_budget.py', 'decision_log.py', 'scorecard.py',
            'route.py', 'stop_cycle.py', 'trust.py', 'critique.py', 'drift_check.py',
        ):
            shutil.copy2(ROOT / 'scripts' / name, self.repo / 'scripts' / name)
        for pat in ('*.yaml', '*.txt'):
            for cfg in (ROOT / 'config').glob(pat):
                shutil.copy2(cfg, self.repo / 'config' / cfg.name)
        shutil.copy2(ROOT / 'skills' / 'router' / 'registry.json',
                     self.repo / 'skills' / 'router' / 'registry.json')
        shutil.copytree(ROOT / 'tests' / 'bad', self.repo / 'tests' / 'bad')
        shutil.copytree(ROOT / 'tests' / 'good', self.repo / 'tests' / 'good')
        shutil.copy2(ROOT / 'state' / 'facts.json', self.repo / 'state' / 'facts.json')
        (self.repo / '.gitignore').write_text('.tmp/\n.muse-cipher/\n', encoding='utf-8')
        (self.repo / 'README.md').write_text('sandbox\n', encoding='utf-8')

        rc_i, out_i = _run(['git', 'init', '-q', str(self.repo)])
        self.assertEqual(rc_i, 0, out_i)
        _run(['git', '-C', str(self.repo), 'config', 'user.name', 'test'])
        _run(['git', '-C', str(self.repo), 'config', 'user.email',
              'test@example.com'])
        _run(['git', '-C', str(self.repo), 'add', '-A'])
        rc_c, out_c = _run(['git', '-C', str(self.repo), 'commit', '-qm', 'sandbox'])
        self.assertEqual(rc_c, 0, out_c)
        self.home = self.tmp / 'home'  # no STOP / directives.yaml
        self.home.mkdir()
        self.state_home = self.tmp / 'state'
        self.state_home.mkdir()
        self.soul = self.tmp / 'SOUL.md'
        self.soul.write_text(
            '<!-- muse-rsi:system:start -->\n## 1. Autonomy\ntest\n<!-- muse-rsi:system:end -->\n',
            encoding='utf-8',
        )
        self.env = dict(os.environ)
        self.env.pop('MUSE_CIPHER_HOME', None)
        self.env.pop('MUSE_RSI_HOME', None)
        self.env['HOME'] = str(self.tmp)
        self.env['MUSE_RSI_SOUL'] = str(self.soul)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run_empty_cycle(self):
        code = (
            "import sys; sys.path.insert(0, %r); "
            "from rsi_cycle import Cycle; "
            "import pathlib; "
            "c = Cycle(repo=pathlib.Path(%r), home=pathlib.Path(%r), "
            "state_home=pathlib.Path(%r)); "
            "raise SystemExit(c.run())"
        ) % (str(self.repo / 'scripts'), str(self.repo), str(self.home),
             str(self.state_home))
        return _run([sys.executable, '-c', code], env=self.env)

    def test_budget_closed_at_end_of_empty_cycle(self):
        rc, out = self._run_empty_cycle()
        self.assertEqual(rc, 0, out)
        budget = json.loads(
            (self.state_home / 'budget.json').read_text(encoding='utf-8'))
        self.assertEqual(budget['status'], 'done',
                         f"budget left {budget['status']}: {out}")
        # The next cycle's start must succeed (no stale active budget).
        rc2, out2 = _run([sys.executable,
                          str(self.repo / 'scripts' / 'run_budget.py'),
                          'start', '--task', 'rsi-cycle-next',
                          '--budget', '40', '--file',
                          str(self.state_home / 'budget.json')], env=self.env)
        self.assertEqual(rc2, 0, out2)


if __name__ == '__main__':
    unittest.main(verbosity=1)
