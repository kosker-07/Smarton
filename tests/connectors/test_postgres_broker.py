"""Composition boundary checks; actual PostgreSQL semantics exercised separately."""
import unittest
from datetime import datetime,timezone
from internal.contracts.service import Context
from internal.connectors.postgres import PostgresReadBroker,RepositoryUnavailable
from internal.connectors.read_broker import Decision

class CompositionTests(unittest.TestCase):
    def setUp(self):
        self.ctx=Context("tenant","member",True,False)
        self.req={"action":"read_authorized_aggregate","source":"ga4_firebase","account":"acct","metric":"sessions"}

    def test_database_failures_are_sanitized(self):
        def failed():
            raise ValueError("private-value")
        broker=PostgresReadBroker(failed,failed,expected_database="fixture")
        self.assertEqual(broker.handle(self.ctx,self.req).decision,Decision.UNAVAILABLE)
        with self.assertRaisesRegex(RepositoryUnavailable,"^connector repository unavailable$"):
            broker._grant(self.ctx,"tenant","member","ga4_firebase","acct")

    def test_untrusted_context_never_opens_database(self):
        calls=[]
        def forbidden():calls.append("called");raise Exception()
        broker=PostgresReadBroker(forbidden,forbidden,expected_database="fixture")
        self.assertEqual(broker.handle(Context("tenant","member",False,False),self.req).decision,Decision.UNAUTHORIZED)
        self.assertEqual(calls,[])
        self.assertEqual(broker._grant(self.ctx,"other","member","ga4_firebase","acct"),None)
        self.assertEqual(broker._aggregate(self.ctx,"other","ga4_firebase","acct","sessions"),None)
        self.assertEqual(calls,[])

    def test_audit_allowlist_never_passes_raw_text(self):
        calls=[]
        def forbidden():calls.append("open");raise Exception()
        broker=PostgresReadBroker(forbidden,forbidden,expected_database="fixture")
        self.assertFalse(broker._audit(self.ctx,"token raw text"))
        self.assertEqual(calls,[])
