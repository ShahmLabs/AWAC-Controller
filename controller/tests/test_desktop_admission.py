"""Exercise the protected host's decision functions without initializing its services."""
import ast
import json
import ntpath
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from types import SimpleNamespace
import unittest

source = Path(__file__).resolve().parents[1].joinpath('host', 'production_host_memory.py')
tree = ast.parse(source.read_bytes())
tree.body = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in {
    'known_desktop_gpu_rows', 'desktop_gpu_activity', 'training_idle_with_progress'}]
exec(compile(tree, str(source), 'exec'))
sys.path.insert(0, r'C:\Program Files\HomeLab\AWAC\Controller')


def row(name='opera.exe', percent=5, engine='3d', **extra):
    return dict(name=name, pid=123, percent=percent, engine=engine,
                image=extra.pop('image', name), **extra)


class DesktopAdmission(unittest.TestCase):
    def allowed(self, *rows):
        return known_desktop_gpu_rows(list(rows), r'C:\Windows', r'C:\Program Files')

    def test_desktop_mix(self):
        dwm = row('dwm.exe', 28, image=r'C:\Windows\System32\dwm.exe')
        self.assertTrue(self.allowed(dwm, row(opera_gpu=True), row(engine='copy', opera_gpu=True)))
        self.assertFalse(self.allowed(dwm, row()))
        self.assertFalse(self.allowed(row('dwm.exe')))
        self.assertFalse(self.allowed(row('trainer.exe', 0.01)))

    def test_low_volume_desktop_renderers(self):
        terminal = row('WindowsTerminal.exe', .2, image=(
            r'C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.25.3551.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe'))
        self.assertTrue(self.allowed(terminal, row('wallpaper64.exe', 1.3, wallpaper_verified=True)))
        self.assertFalse(self.allowed(row('WindowsTerminal.exe', .2)))
        self.assertFalse(self.allowed(row('wallpaper64.exe', .2)))
        self.assertFalse(self.allowed(terminal, row('wallpaper64.exe', 3, wallpaper_verified=True)))
        self.assertFalse(self.allowed(row('wallpaper64.exe', .1, 'compute', wallpaper_verified=True)))

    def test_system_copy_requires_kernel_identity(self):
        system = dict(name='System', pid=4, image='', engine='copy', percent=2.1)
        self.assertTrue(self.allowed(system))
        for change in (dict(pid=12), dict(engine='3d'), dict(percent=3.1)):
            self.assertFalse(self.allowed({**system, **change}))

    def test_block_other_engines(self):
        for engine in ('compute', 'compute_0', 'cuda', 'videodecode', 'videoencode', 'unknown'):
            self.assertFalse(self.allowed(row(engine=engine, opera_gpu=True)), engine)

    def test_aggregate_limits(self):
        self.assertFalse(self.allowed(row(percent=7, opera_gpu=True), row(percent=6, opera_gpu=True)))
        self.assertFalse(self.allowed(row('dwm.exe', 40, image=r'C:\Windows\System32\dwm.exe'),
                                      row(percent=11, opera_gpu=True)))

    def idle(self, used=1200, utilization=42, probe=True, release=False, driver='WDDM'):
        clock = [0]
        def sample(query):
            clock[0] += 1
            return f'GPU-test,{used},{utilization},{driver},Enabled'
        gate = SimpleNamespace(paused=lambda: True)
        evidence = SimpleNamespace(boundaries=[gate.paused], resident=lambda: [], uuid='GPU-test',
                                   max_used_mib=4096, gpu=SimpleNamespace(query=sample))
        return training_idle_with_progress(
            evidence, {'gate': gate}, clock=lambda: clock[0], sleep=lambda _: None, log=lambda _: None,
            window=5, display_release=release, display_probe=lambda allow_empty: probe() if callable(probe) else probe)

    def test_compute_or_missing_evidence_resets_streak(self):
        for bad in (False, None):
            samples = iter([True, True, bad, True, True])
            self.assertFalse(self.idle(probe=lambda: next(samples)))

    def test_ownership_checks_both_directions(self):
        for release in (True, False):
            self.assertTrue(self.idle(release=release))
            self.assertFalse(self.idle(probe=False, release=release))
            self.assertFalse(self.idle(utilization=0, probe=False, release=release))
            self.assertFalse(self.idle(used=1537, release=release))
            self.assertFalse(self.idle(utilization=51, release=release))
            self.assertFalse(self.idle(driver='TCC', release=release))


if __name__ == '__main__':
    unittest.main()
