"""Only completed work can be retried. Use temporary receipts and no live pipes."""
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

root = Path(__file__).resolve().parents[2] / 'deployed' / 'AWAC' / 'Controller'
sys.path[:0] = [str(root/'workers'), str(root/'transport')]
import worker_pipe_client as cli


@unittest.skipUnless(os.name == 'nt', 'Windows user protection')
class CompletionTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.enterContext(patch.dict(os.environ, LOCALAPPDATA=folder.name))
        self.send = self.enterContext(patch.object(cli, 'client'))
        self.args = [str(cli.ROOT/'hevc.db'), 'leave', 'hevc-validation', 'a'*32]

    def test_outage_then_lost_acknowledgement(self):
        self.send.side_effect = [TimeoutError(), OSError(), {'ok': True, 'result': {'released': True}}]
        with self.assertRaises(TimeoutError):
            cli.run(self.args)
        pending, = self.root.rglob('*.pending')
        self.assertNotIn(self.args[-1].encode(), pending.read_bytes())
        self.assertEqual(cli.retry_releases(), 1)
        self.assertTrue(pending.exists())
        self.assertEqual(cli.retry_releases(), 0)
        self.assertFalse(pending.exists())
        self.assertEqual(cli.retry_releases(), 0)
        self.assertEqual(self.send.call_count, 3)
        for call in self.send.call_args_list[1:]:
            self.assertEqual(call.args, ('AWAC-Workers', {'action': 'worker-confirm-release',
                                                         'producer': self.args[2], 'token': self.args[3]}))

    def test_failed_entry_and_invalid_completion_are_never_sent_again(self):
        self.send.side_effect = TimeoutError()
        with self.assertRaises(TimeoutError):
            cli.run([self.args[0], 'enter', 'hevc'])
        self.assertEqual(list(self.root.iterdir()), [])
        self.send.reset_mock()
        cli.defer_release('hevc', 'invalid')
        (cli.release_folder()/'broken.pending').write_bytes(b'bad')
        self.assertEqual(cli.retry_releases(), 1)
        self.send.assert_not_called()
