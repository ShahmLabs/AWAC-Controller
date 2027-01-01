import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

root = Path(__file__).resolve().parents[2]
deployed = root / 'deployed/AWAC/Controller'
paths = [deployed / folder for folder in ('state', 'control', 'runtime')]
paths.append(root / 'controller/network')
with patch.object(sys, 'path', list(map(str, paths)) + sys.path):
    import boot_gate_resilient as gate


class ScriptIntegrityTests(unittest.TestCase):
    def test_worker_recovery_only_runs_between_transport_retries(self):
        self.gate.live = Mock(side_effect=[gate.DockerReadUnavailable(), True])
        progress, sleep = Mock(), Mock()
        with patch('builtins.print'):
            self.assertTrue(self.gate.startup_live({}, sleep=sleep, progress=progress))
        progress.assert_called_once_with()
        sleep.assert_called_once_with(2)
        self.gate.live = Mock(side_effect=RuntimeError('integrity failure'))
        with self.assertRaisesRegex(RuntimeError, 'integrity failure'):
            self.gate.startup_live({}, sleep=sleep, progress=progress)
        progress.assert_called_once_with()
        sleep.assert_called_once_with(2)

    def test_unicode_inventory_and_missing_container_retry(self):
        import json, subprocess
        uid = 'a' * 64
        row = {'Id': uid, 'Name': '/juice-shop', 'NetworkSettings': {'Networks': {}},
               'Config': {'Labels': {'title': 'OWASP Juice Shop ” café العربية 🧃'}}}
        blob = json.dumps([row], ensure_ascii=False).encode('utf-8')
        with self.assertRaises(UnicodeDecodeError):
            blob.decode('cp1252')
        self.runner.side_effect = [Mock(stdout=uid.encode()),
                                   subprocess.CalledProcessError(1, 'docker', stderr=b'No such container: ' + uid.encode()),
                                   Mock(stdout=uid.encode()), Mock(stdout=blob)]
        self.assertEqual(self.gate.container_inventory(), [row])
        self.assertNotIn('text', self.runner.call_args.kwargs)

    def test_incomplete_docker_reads_never_pass_inventory(self):
        uid = b'a' * 64
        for output in (None, b'', b'\xff', b'[{', b'[]', b'null', b'[{}]'):
            with self.subTest(output=output):
                self.runner.side_effect = [Mock(stdout=uid), Mock(stdout=output)]
                with self.assertRaises(gate.DockerReadUnavailable):
                    self.gate.container_inventory()
        self.runner.side_effect = FileNotFoundError()
        with self.assertRaises(gate.DockerReadUnavailable):
            self.gate.container_inventory()

    def setUp(self):
        self.runner = Mock()
        self.gate = gate.BootGate('.', self.runner)
        self.row = dict(name=gate.NETWORK_SCRIPT.name, path=str(gate.NETWORK_SCRIPT), candidate='original')
        plan = dict(docker_stage='.', worker_files=[], docker_files=[self.row])
        self.gate.plan = lambda: (plan, dict(runtime={}, keyHash='ok'))

    def check(self, value):
        def digest(path):
            if Path(path) != Path(self.row['path']):
                return 'ok'
            if isinstance(value, OSError):
                raise value
            return value

        with patch.object(gate, 'digest', digest), patch('builtins.print'):
            self.gate.files()

    def test_warn_once_per_change_and_recover(self):
        self.check(gate.REVIEWED_NETWORK)
        self.runner.assert_not_called()
        self.check('unknown')
        self.check('unknown')
        self.runner.assert_called_once()
        self.assertIn('WARNING', self.runner.call_args.args[0])
        self.runner.side_effect = OSError()
        self.check(FileNotFoundError())
        self.check(PermissionError())
        self.check('original')
        self.assertEqual(self.runner.call_count, 3)
        self.assertFalse(self.gate.script_warnings)

    def test_monitor_review_is_exact_and_required_on_each_update(self):
        with patch.object(gate, 'digest', side_effect=[
                gate.REVIEWED_SHARED_COLLECTOR, '0' * 64, FileNotFoundError()]):
            self.gate.require_monitor_review()
            for _ in range(2):
                with self.assertRaisesRegex(RuntimeError, 'monitoring integrity not reviewed'):
                    self.gate.require_monitor_review()

    def test_policy_still_required(self):
        self.row.update(name='update-policy.json', path='update-policy.json')
        with self.assertRaisesRegex(RuntimeError, 'Docker source drift'):
            self.check('changed')
