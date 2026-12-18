# SPDX-License-Identifier: Apache-2.0
"""Run with python-fido2 2.x: python3 -B tests/ctap_bench_test.py"""
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'utils'))
import ctap_bench as bench


class BenchTests(unittest.TestCase):
    def test_selection(self):
        a, b = (SimpleNamespace(serial_number=s) for s in ('A', 'B'))
        self.assertIs(bench.select_device([a, b], 'B'), b)
        for devices, serial in [([a, b], None), ([a, a], 'A'), ([b], 'A')]:
            with self.assertRaises(SystemExit):
                bench.select_device(devices, serial)

    def test_ping(self):
        data = bench.ping_payload(58)
        dev = Mock()
        dev.ping.return_value = data
        bench.ping(dev, data)
        dev.ping.return_value = data[:-1]
        with self.assertRaises(SystemExit):
            bench.ping(dev, data)
        with self.assertRaises(SystemExit):
            bench.ping_payload(0)

    @patch.object(bench, 'getpass', return_value='test-only')
    @patch.object(bench, 'ClientPin')
    def test_tokens(self, client, prompt):
        opts = dict(clientPin=True, makeCredUvNotRqd=True)
        ctap = SimpleNamespace(info=SimpleNamespace(options=opts))
        args = ('bench.local', bytes(32))
        self.assertEqual(bench.authorization(ctap, False, *args)(1), {})
        prompt.assert_not_called()
        prepare = bench.authorization(ctap, True, *args)
        pin = client.return_value
        for permission in (1, 1, 2):
            auth = prepare(permission)
            pin.get_pin_token.assert_called_with('test-only', permission, args[0])
            self.assertEqual(auth['pin_uv_param'], pin.protocol.authenticate.return_value)
        self.assertEqual(pin.get_pin_token.call_count, 3)
        opts.update(uv=True, alwaysUv=True, clientPin=False)
        bench.authorization(ctap, False, *args)(2)
        pin.get_uv_token.assert_called_once_with(2, args[0])
        prompt.assert_called_once()


if __name__ == '__main__':
    unittest.main()
