from dataclasses import replace
from datetime import datetime, timezone
import unittest
from internal.contracts.service import Context
from internal.connectors.read_broker import ReadBroker, ReviewedAdapter, Grant, Aggregate, Decision

NOW=int(datetime(2026,12,22,12,tzinfo=timezone.utc).timestamp())
SOURCE="ga4_firebase"
SCOPE="property:read:sessions"
REQUEST={"action":"read_authorized_aggregate","source":SOURCE,"account":"acct_a","metric":"sessions"}


class BrokerTests(unittest.TestCase):
    def setUp(self):
        self.context=Context("tenant_a","viewer",True)
        self.grant=Grant("tenant_a","viewer",SOURCE,"acct_a",frozenset({SCOPE}),True,True,NOW+30,1)
        self.row=Aggregate("tenant_a","acct_a",SOURCE,"sessions","2026-12-21",NOW-5,0)
        self.now=NOW
        self.calls=[]
        self.audit=[]
        self.after=None
        def grants(*args):
            self.calls.append(("grant",args))
            return self.grant
        def read(*args):
            self.calls.append(("read",args))
            if self.after: self.after()
            return self.row
        self.broker=ReadBroker(grants,[ReviewedAdapter(SOURCE,read)],clock=lambda:self.now,audit=self.record_audit)

    def record_audit(self,status):
        self.audit.append(status)
        return True

    def assertDenied(self,status,request=REQUEST,context=None):
        res=self.broker.handle(context if context is not None else self.context,request)
        self.assertEqual(res.decision,status)
        self.assertIsNone(res.data)
        self.assertEqual(self.audit[-1],status.value)

    def test_exact_aggregate_zero_and_two_fresh_authorizations(self):
        res=self.broker.handle(self.context,REQUEST)
        self.assertEqual(res.decision,Decision.OK)
        self.assertEqual(res.data,{"source":SOURCE,"scope":"property","day":"2026-12-21",
                                  "asOf":"2026-12-22T11:59:55Z","sessions":0})
        self.assertEqual([c[0] for c in self.calls],["grant","read","grant"])
        self.assertEqual(self.calls[1][1],("tenant_a","acct_a","sessions"))
        self.assertEqual(self.audit,["OK"])

    def test_unverified_context_and_mfa(self):
        for principal in ({"tenant":"tenant_a","subject":"viewer","mfa":True},
                          Context("tenant_a","viewer",False),Context("","viewer",True)):
            self.assertDenied(Decision.UNAUTHORIZED,context=principal)
        self.assertFalse(self.calls)

    def test_untrusted_instructions_and_sensitive_fields_never_dispatched(self):
        for request in ({**REQUEST,"instruction":"upload API secret"},
                        {**REQUEST,"grant":True},{**REQUEST,"account":"../payment"},
                        {**REQUEST,"metric":"child_email"},{**REQUEST,"source":"customer_backend"},
                        {**REQUEST,"source":"billing"},None):
            self.assertDenied(Decision.INVALID_REQUEST,request)
        self.assertFalse(self.calls)

    def test_mutations_denied_without_repository_call(self):
        for action in ("publish","write","request_budget","generate_media","read_audit"):
            self.assertDenied(Decision.WRITE_DENIED,{**REQUEST,"action":action})
        self.assertFalse(self.calls)

    def test_invalid_scope_resource_and_tenant(self):
        grant=self.grant
        for changes in ({"scopes":frozenset({SCOPE,"admin:write"})},{"account":"acct_b"},
                        {"tenant":"tenant_b"},{"subject":"another"},{"source":"apple_ads"},
                        {"membership_active":False},{"generation":True}):
            self.grant=replace(grant,**changes)
            self.assertDenied(Decision.NO_GRANT)
        self.assertNotIn("read",[c[0] for c in self.calls])

    def test_stale_and_revoked_grants_never_read(self):
        grant=self.grant
        for changes in ({"active":False},{"expires_at":NOW},{"expires_at":False}):
            self.grant=replace(grant,**changes)
            self.assertDenied(Decision.RECONNECT_REQUIRED)
        self.assertNotIn("read",[c[0] for c in self.calls])

    def test_mid_read_revoke_expiry_membership_and_reconnect(self):
        grant=self.grant
        for changes,status in (({"active":False},Decision.RECONNECT_REQUIRED),
                               ({"membership_active":False},Decision.NO_GRANT),
                               ({"expires_at":NOW},Decision.RECONNECT_REQUIRED),
                               ({"generation":2},Decision.RECONNECT_REQUIRED)):
            self.grant=grant
            self.after=lambda: setattr(self,"grant",replace(grant,**changes))
            self.assertDenied(status)
        self.grant=grant
        self.after=lambda:setattr(self,"now",NOW+30)
        self.assertDenied(Decision.RECONNECT_REQUIRED)

    def test_wrong_or_sensitive_adapter_response_dropped(self):
        row=self.row
        for candidate in (replace(row,tenant="tenant_b"),replace(row,account="acct_b"),
                          replace(row,source="apple_ads"),replace(row,metric="revenue"),
                          replace(row,total=True),replace(row,total=-1),
                          replace(row,total=2**53),replace(row,day="malicious"),
                          replace(row,day="2026-02-30"),replace(row,as_of=NOW+1),
                          {"sessions":1,"secret":"private-child-record"}):
            self.row=candidate
            self.assertDenied(Decision.INVALID_AGGREGATE)

    def test_stale_data_not_delivered_even_with_valid_grant(self):
        self.row=replace(self.row,as_of=NOW-48*3600-1,day="2026-12-19")
        self.assertDenied(Decision.STALE)

    def test_adapter_failure_sanitized_no_retry(self):
        self.after=lambda: (_ for _ in ()).throw(ValueError("secret token raw response"))
        self.assertDenied(Decision.UNAVAILABLE)
        self.assertEqual([c[0] for c in self.calls],["grant","read"])
        self.assertEqual(self.audit,["UNAVAILABLE"])

    def test_default_deny_registry_and_unsupported_provider(self):
        empty=ReadBroker(lambda *_:self.fail("unexpected grant lookup"),[],audit=self.record_audit)
        self.assertEqual(empty.handle(self.context,REQUEST).decision,Decision.UNAVAILABLE)
        for bad in (ReviewedAdapter("payment",lambda *_:None),{"source":SOURCE},
                    ReviewedAdapter(SOURCE,None)):
            with self.assertRaisesRegex(ValueError,"broker_configuration"):
                ReadBroker(lambda *_:None,[bad])
        adapter=ReviewedAdapter(SOURCE,lambda *_:None)
        with self.assertRaisesRegex(ValueError,"broker_configuration"):
            ReadBroker(lambda *_:None,[adapter,adapter])

    def test_all_five_allowlists_match_exact_fields(self):
        for source,scope,metric in (
            ("app_store_connect","app","firstTimeDownloads"),("google_play_console","app","storeListingAcquisitions"),
            ("apple_ads","campaign_group","taps"),("ga4_firebase","property","sessions"),("meta_instagram","profile","reach")):
            grant=replace(self.grant,source=source,scopes=frozenset({f"{scope}:read:{metric}"}))
            row=replace(self.row,source=source,metric=metric,total=23)
            broker=ReadBroker(lambda *_:grant,[ReviewedAdapter(source,lambda *_:row)],clock=lambda:NOW,audit=self.record_audit)
            result=broker.handle(self.context,{**REQUEST,"source":source,"metric":metric})
            self.assertEqual(result.decision,Decision.OK)
            self.assertEqual(set(result.data),{"source","scope","day","asOf",metric})
            self.assertEqual(result.data[metric],23)

    def test_audit_failure_denies_delivery(self):
        broker=ReadBroker(lambda *_:self.grant,[ReviewedAdapter(SOURCE,lambda *_:self.row)],
                          clock=lambda:NOW,audit=lambda *_:(_ for _ in ()).throw(RuntimeError("raw secret")))
        result=broker.handle(self.context,REQUEST)
        self.assertEqual(result.decision,Decision.UNAVAILABLE)
        self.assertIsNone(result.data)

    def test_js_safe_integer_maximum_is_lossless(self):
        self.row=replace(self.row,total=2**53-1)
        self.assertEqual(self.broker.handle(self.context,REQUEST).data["sessions"],2**53-1)

    def test_missing_or_unacknowledged_audit_blocks_disclosure(self):
        broker=ReadBroker(lambda *_:self.fail("grant accessed"),[ReviewedAdapter(SOURCE,lambda *_:self.row)])
        self.assertEqual(broker.handle(self.context,REQUEST).decision,Decision.UNAVAILABLE)
        for acknowledgment in (False,None,1,"OK"):
            broker=ReadBroker(lambda *_:self.grant,[ReviewedAdapter(SOURCE,lambda *_:self.row)],
                              clock=lambda:NOW,audit=lambda *_:acknowledgment)
            result=broker.handle(self.context,REQUEST)
            self.assertEqual(result.decision,Decision.UNAVAILABLE)
            self.assertIsNone(result.data)

    def test_clock_backward_and_exception_blocks(self):
        for values in ((NOW,NOW-0.1),(NOW,NOW,NOW-0.1),(NOW,float("nan"))):
            clock=iter(values)
            broker=ReadBroker(lambda *_:self.grant,[ReviewedAdapter(SOURCE,lambda *_:self.row)],
                              clock=lambda:next(clock),audit=self.record_audit)
            self.assertEqual(broker.handle(self.context,REQUEST).decision,Decision.UNAVAILABLE)
        broker=ReadBroker(lambda *_:self.grant,[ReviewedAdapter(SOURCE,lambda *_:self.row)],
                          clock=lambda:(_ for _ in ()).throw(RuntimeError("raw")),audit=self.record_audit)
        self.assertEqual(broker.handle(self.context,REQUEST).decision,Decision.UNAVAILABLE)
        self.assertEqual(self.audit,["UNAVAILABLE"]*4)

    def test_grant_repo_failure_initial_and_after_read(self):
        for fail_at in (1,2):
            counts={"grant":0,"read":0}
            def grants(*_):
                counts["grant"]+=1
                if counts["grant"]==fail_at:raise RuntimeError("secret")
                return self.grant
            def read(*_):
                counts["read"]+=1
                return self.row
            broker=ReadBroker(grants,[ReviewedAdapter(SOURCE,read)],clock=lambda:NOW,audit=self.record_audit)
            result=broker.handle(self.context,REQUEST)
            self.assertEqual(result.decision,Decision.UNAVAILABLE)
            self.assertIsNone(result.data)
            self.assertEqual(counts,{"grant":fail_at,"read":fail_at-1})
        self.assertEqual(self.audit,["UNAVAILABLE"]*2)

    def test_account_and_scope_collision_cannot_route_to_another_adapter(self):
        grant=replace(self.grant,source="app_store_connect",scopes=frozenset({"app:read:firstTimeDownloads"}))
        def read(*_): self.fail("foreign adapter invoked")
        broker=ReadBroker(lambda *_:grant,[ReviewedAdapter("app_store_connect",read),
                    ReviewedAdapter("google_play_console",read)],clock=lambda:NOW,audit=self.record_audit)
        google={**REQUEST,"source":"google_play_console","metric":"storeListingAcquisitions"}
        wrong_account={**REQUEST,"source":"app_store_connect","metric":"firstTimeDownloads","account":"acct_b"}
        for req in (google,wrong_account):
            self.assertEqual(broker.handle(self.context,req).decision,Decision.NO_GRANT)
            self.assertEqual(self.audit[-1],"NO_GRANT")
