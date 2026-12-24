import unittest
from internal.recovery.quarantine import RecoveryQuarantine,RecoveryUnavailable

class RecoveryInputTests(unittest.TestCase):
    def test_invalid_configuration(self):
        for bad in ("","x"*64,None):
            with self.assertRaises(ValueError):RecoveryQuarantine(lambda:None,expected_database=bad)
    def test_unavailable_sanitized(self):
        obj=RecoveryQuarantine(lambda:(_ for _ in ()).throw(RuntimeError("secret")),expected_database="fixture")
        with self.assertRaisesRegex(RecoveryUnavailable,"^recovery quarantine unconfirmed$"):obj.quarantine()
    def test_constructor_does_not_call(self):
        RecoveryQuarantine(lambda:self.fail("automatic invocation"),expected_database="fixture")
