# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'utils'))
from provision import ProvisionError, UTILS, provision


class Card:
    def __init__(self, process):
        self.process = process

    def transmit(self, apdu):
        self.process.stdin.write(struct.pack('<H', len(apdu)) + bytes(apdu))
        self.process.stdin.flush()
        size, = struct.unpack('<H', self.process.stdout.read(2))
        if not 2 <= size <= 258:
            raise ValueError('Invalid short APDU response length')
        reply = self.process.stdout.read(size)
        return reply[:-2], reply[-2], reply[-1]


fixture = bytes.fromhex((UTILS / 'demo-only.hex').read_text())
with subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
    card = Card(proc)
    provision(card, bytes.fromhex('01020304'), fixture[:32], fixture[32:])
    try:
        provision(card, bytes.fromhex('05060708'), fixture[:32], fixture[32:])
    except ProvisionError as exc:
        if 'Serial already set' not in str(exc):
            raise
    else:
        raise AssertionError('Reprovisioning was not blocked')
    proc.stdin.close()
    if proc.wait(timeout=10) != 0:
        raise RuntimeError('Storage test failed')
