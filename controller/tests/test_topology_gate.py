import unittest

from network.topology_gate import BACKEND, GATEWAY, PRIVATE, SHARED, validate


def endpoint(name, network, aliases=()):
    return {'name': name, 'networks': [{'name': network, 'aliases': aliases}]}


class TopologyTests(unittest.TestCase):
    def setUp(self):
        gateway = endpoint(GATEWAY, SHARED, ['ollama', 'local-ollama'])
        gateway['networks'].append({'name': PRIVATE})
        gateway['ports'] = {f'{p}/tcp': [{'HostIp': '127.0.0.1', 'HostPort': str(p)}]
                            for p in (11434, 11435)}
        self.services = [gateway, endpoint(BACKEND, PRIVATE)]

    def test_isolated_stack_during_consumer_restart(self):
        rows = self.services + [endpoint('/test', 'isolated', ['ollama'])]
        self.assertEqual(validate({'errors': [], 'containers': rows}, True)['status'], 'PASS')

    def test_reject_untrusted_endpoints(self):
        for extra in (endpoint('/test', PRIVATE), endpoint('/test', SHARED, ['ollama']),
                      dict(endpoint('/test', 'isolated'), ports={
                          '80/tcp': [{'HostIp': '0.0.0.0', 'HostPort': '11435'}]})):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                validate({'errors': [], 'containers': self.services + [extra]}, True)
