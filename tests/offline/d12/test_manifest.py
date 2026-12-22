"""Check exact manifest bytes from stdin before reviewing the pilot offline."""

import hashlib
import sys
import unittest
from pathlib import Path


# board/PILOT-DELIVERY.md, 22 Dec 00:02 TRT. Identity only, not call evidence.
PILOT_SHA256 = '50224abf459e7896859105bdf1789f5142cd8a24776f20921f683510362268f6'


def check_manifest(raw, expected=PILOT_SHA256):
    observed = hashlib.sha256(raw).hexdigest()
    if not raw or observed != expected:
        raise ValueError(f'missing or stale manifest: SHA-256 {observed}')
    return observed


class ManifestIdentity(unittest.TestCase):
    def test_exact_bytes_only(self):
        # Use the existing fixture as arbitrary bytes, never as pilot output.
        raw = Path(__file__).with_name('t26-v1.json').read_bytes()
        pin = hashlib.sha256(raw).hexdigest()
        self.assertEqual(check_manifest(raw, pin), pin)
        with self.assertRaises(ValueError):
            check_manifest(raw + b'\n', pin)

    def test_reject_fixture_as_pilot(self):
        with self.assertRaises(ValueError):
            check_manifest(Path(__file__).with_name('t26-v1.json').read_bytes())


if __name__ == '__main__':
    try:
        print('Manifest identity only:', check_manifest(sys.stdin.buffer.read()))
    except ValueError as error:
        sys.exit(str(error))
