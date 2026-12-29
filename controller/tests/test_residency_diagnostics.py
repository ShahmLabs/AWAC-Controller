import sys
import unittest
from pathlib import Path
from unittest.mock import patch

runtime = Path(__file__).resolve().parents[2] / 'code-direct-27b-v1'
with patch.object(sys, 'path', [str(runtime)] + sys.path):
    from residency_diagnostics import Incident, classify


class ResidencyDiagnosticsTests(unittest.TestCase):
    def test_low_ram_after_readiness(self):
        error = RuntimeError('RAM below 1024 MiB for 5 seconds after readiness')
        incident = Incident('gateway', '35B', 131072)
        with patch('builtins.print'):
            failure = incident.fail(error)
        self.assertEqual(failure['reason'], 'memory_pressure')
        self.assertEqual(failure['message'], 'Low system RAM. Available memory stayed below 1024 MiB for 5 seconds.')
        rollback = RuntimeError('27B load failed; RTX 4B restored')
        rollback.__cause__ = error
        self.assertEqual(classify(rollback), classify(error))

    def test_roleplay_reports_measured_ram(self):
        for text in ('Roleplay requires 2048 MiB free RAM, RAM=819 MiB',
                     'RP critical RAM headroom: 819 MiB (floor 2048 MiB)'):
            self.assertEqual(classify(RuntimeError(text)),
                             ('memory_pressure', 'Low system RAM. 819 MiB available, 2048 MiB required.'))

    def test_unverified_errors_do_not_claim_low_ram(self):
        for text in ('Physical memory telemetry invalid', 'RAM did not stabilize after model readiness',
                     'RAM below 1024 MiB for 5 seconds after readiness: extra details'):
            self.assertEqual(classify(RuntimeError(text))[0], 'unknown')
        self.assertNotIn('system RAM', classify(MemoryError())[1])
