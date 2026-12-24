import unittest
from unittest.mock import Mock
from internal.auth.session import PostgresSessionAuthority, VerifiedIdentity, _digest
from hashlib import sha256

class SessionTest(unittest.TestCase):
    def setUp(self):
        self.connection=Mock(side_effect=AssertionError("must not access DB"))
        self.auth=PostgresSessionAuthority(self.connection,self.connection,self.connection,expected_database="disposable")
    def test_exact_token_alphabet_and_length(self):
        self.assertEqual(_digest("a"*43),sha256(b"a"*43).digest())
        for token in ("a"*42,"a"*44,"a"*42+"=", "a"*42+"é",None,True):
            self.assertIsNone(self.auth.verify(token))
        self.connection.assert_not_called()
    def test_untrusted_shapes_and_mfa(self):
        for value in ({"tenant":"T","subject":"S","mfa":True},VerifiedIdentity("T","S",False),None):
            self.assertIsNone(self.auth.issue(value));self.assertFalse(self.auth.revoke(value,"a"*43))
        self.connection.assert_not_called()
    def test_bounds(self):
        identity=VerifiedIdentity("T","S",True)
        for ttl in (0,901,True,1.5):
            self.assertIsNone(self.auth.issue(identity,ttl))
        self.connection.assert_not_called()
