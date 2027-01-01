"""Exercise the host pipe while a model handoff owns the mutation lock."""
import ast
from pathlib import Path
from types import SimpleNamespace as NS
from unittest import TestCase
from unittest.mock import Mock


class LoadingStatus(TestCase):
    def setUp(self):
        source = Path(__file__).resolve().parents[1] / 'host' / 'production_host_memory.py'
        tree = ast.parse(source.read_bytes())
        tree.body = [f for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)
                     and f.name in ('command', 'native_storage_status')]
        self.lock = Mock()
        self.lock.acquire.return_value = False
        bridge = NS(u=NS(status=Mock(side_effect=OSError)), ready=True, r=NS(fault=False), client=Mock())
        bridge.client.command.return_value = dict(admitting=True, active=0, drained=False)
        env = dict(config={'operators': ['operator']}, runtime=NS(host=NS(lock=self.lock, bridge=bridge)),
                   native=NS(renewal=NS(fault=False)), healthy=NS(is_set=lambda: True),
                   telemetry=NS(read=lambda *_: ('normal', None)), Telemetry=NS(controller=None),
                   boundaries={}, ingress_suspended=NS(is_set=lambda: False))
        exec(compile(tree, str(source), 'exec'), env)
        self.command = env['command']

    def test_busy_reads_never_authorize_changes(self):
        status = self.command('operator', {'action': 'native-storage-status'})
        self.assertTrue(status['fenced'])
        self.assertEqual(status['gateway']['active'], 0)
        self.lock.acquire.assert_called_once_with(timeout=0.2)
        with self.assertRaises(RuntimeError):
            self.command('operator', {'action': 'maintenance'})
        self.lock.release.assert_not_called()
        self.assertTrue(self.command('operator', {'action': 'status'})['ready'])

    def test_access_and_release(self):
        with self.assertRaises(PermissionError):
            self.command('stranger', {'action': 'native-storage-status'})
        self.lock.acquire.assert_not_called()
        self.lock.acquire.return_value = True
        with self.assertRaises(OSError):
            self.command('operator', {'action': 'native-storage-status'})
        self.lock.release.assert_called_once()
