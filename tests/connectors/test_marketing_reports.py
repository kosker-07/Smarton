import json
from dataclasses import replace
from datetime import datetime,timezone
from hashlib import sha256
import unittest

from internal.contracts.service import Context
from internal.connectors.read_broker import Grant,Decision
from internal.connectors.marketing_reports import (
    APPLE,GOOGLE,MarketingBinding,MarketingAuthority,AuthorizedMarketingReport,MarketingReportBroker,_POLICY,
)

NOW=int(datetime(2026,12,22,15,tzinfo=timezone.utc).timestamp())

class MarketingReportTest(unittest.TestCase):
    def setUp(self):
        self.ctx=Context("tenant-A","viewer-A",True,False)
        self.calls=[];self.audit=[];self.now=NOW;self.audit_ok=True
        self.configure(APPLE)
    def configure(self,source,**kwargs):
        metric,scope,fmt,origin,metric_scope,definition=_POLICY[source]
        if source==APPLE:
            b=MarketingBinding("tenant-A",source,"private-account","123","456","789",None,None,None,None,"UTC","USD",3,8)
        else:
            b=MarketingBinding("tenant-A",source,"private-account","111","com.fixture.app",None,"222","333","Android","1:111:android:af1200","Europe/Istanbul","EUR",3,8)
        b=replace(b,**kwargs);self.binding=b
        self.grant=Grant("tenant-A","viewer-A",source,b.account,frozenset({scope}),True,True,NOW+120,8)
        self.authority=MarketingAuthority(self.grant,b)
        self.req={"source":source,"account":b.account,"metric":metric,"action":"read_authorized_aggregate"}
        self.payload={"day":"2026-12-20","timeZone":b.time_zone,"currency":b.currency,"metric":metric,"definition":definition,
            "scope":metric_scope,"providerAccountId":b.provider_account,"appId":b.app_id,"rowCount":1,
            "complete":True,"unsegmented":True,"total":42,"paginationComplete":True}
        if source==APPLE:self.payload.update(campaignId=b.campaign_id,promotedObjectType="APPSTORE_APP",requestGranularity=None)
        else:self.payload.update(propertyId=b.property_id,streamId=b.stream_id,platform=b.platform,firebaseAppId=b.firebase_app_id,
            thresholded=False,sampled=False,truncated=False,dataLossFromOtherRow=False,schemaRestricted=False,empty=False,requestCurrencyOverride=None,propertyCurrencyVerified=True)
        raw=json.dumps(self.payload,separators=(",",":")).encode()
        self.report=AuthorizedMarketingReport(b.tenant,self.ctx.subject,source,b.account,scope,fmt,origin,b.fingerprint,
                      b.generation,b.grant_generation,self.payload["day"],NOW-60,True,True,True,sha256(raw).digest(),raw)
    def authority_repo(self,*args):
        self.calls.append(("authority",args));return self.authority
    def report_repo(self,context,binding,grant):
        self.calls.append(("report",binding.source));return self.report
    def audit_repo(self,context,decision):
        self.audit.append(decision);return self.audit_ok
    def broker(self,authority=None,report=None,audit=None):
        return MarketingReportBroker(authority or self.authority_repo,report or self.report_repo,
                                     audit=audit or self.audit_repo,clock=lambda:self.now)
    def read(self,**kwargs):
        return self.broker(**kwargs).handle(self.ctx,self.req)
    def change_payload(self,**updates):
        raw=json.dumps({**self.payload,**updates}).encode()
        self.report=replace(self.report,payload=raw,payload_sha256=sha256(raw).digest())
    def deny(self,**kwargs):
        result=self.read(**kwargs);self.assertNotEqual(result.decision,Decision.OK);self.assertIsNone(result.data)
        return result
    def test_apple_exact_aggregate_metadata_no_ids(self):
        r=self.read()
        self.assertEqual(r.decision,Decision.OK)
        self.assertEqual(r.data,{"source":APPLE,"scope":"campaign_group","day":"2026-12-20","taps":42,
            "asOf":"2026-12-22T14:59:00Z","resultSchemaVersion":"w17-marketing-aggregate-v1","metricScope":"app_campaign","metricDefinition":"apple-ads-platform-v1-taps",
            "reportingTimeZone":"UTC","currency":"USD"})
        self.assertEqual([x[0] for x in self.calls],["authority","report","authority"])
        self.assertEqual(self.audit,["OK"])
    def test_ga4_exact_app_stream_aggregate_metadata_no_ids(self):
        self.configure(GOOGLE);r=self.read()
        self.assertEqual(r.decision,Decision.OK);self.assertEqual(r.data["sessions"],42)
        self.assertEqual(r.data["reportingTimeZone"],"Europe/Istanbul")
        self.assertEqual(r.data["metricScope"],"app_stream")
        self.assertNotIn("providerAccountId",r.data);self.assertNotIn("propertyId",r.data)
        self.assertNotIn("streamId",r.data);self.assertNotIn("firebaseAppId",r.data)
    def test_explicit_zero_total_valid_not_missing(self):
        for source in (APPLE,GOOGLE):
            self.configure(source);self.change_payload(total=0)
            self.assertEqual(self.read().data[_POLICY[source][0]],0)
            self.report=None;self.deny()
    def test_no_grant_no_read(self):
        self.authority=MarketingAuthority(replace(self.grant,active=False),self.binding)
        self.assertEqual(self.deny().decision,Decision.RECONNECT_REQUIRED)
        self.assertEqual([x[0] for x in self.calls],["authority"])
    def test_scope_overbroad_or_wrong_tenant(self):
        for change in ({"scopes":frozenset({"campaign_group:read:taps","ad:write"})},{"tenant":"other"},{"membership_active":False}):
            self.configure(APPLE);self.authority=MarketingAuthority(replace(self.grant,**change),self.binding)
            self.calls.clear();self.deny();self.assertEqual([x[0] for x in self.calls],["authority"])
    def test_unauthenticated_and_non_read_actions(self):
        r=self.broker().handle(Context("tenant-A","viewer-A",False,False),self.req)
        self.assertEqual(r.decision,Decision.UNAUTHORIZED);self.assertEqual(self.calls,[])
        for action in ("edit_campaign","purchase_ads","get_user","read_events"):
            r=self.broker().handle(self.ctx,dict(self.req,action=action))
            self.assertEqual(r.decision,Decision.WRITE_DENIED)
        self.assertEqual(self.calls,[])
    def test_no_currency_override_and_property_currency_verified(self):
        for changes in ({"requestCurrencyOverride":"EUR"},{"requestCurrencyOverride":"USD"},{"propertyCurrencyVerified":False}):
            self.configure(GOOGLE);self.change_payload(**changes);self.deny()
        self.configure(GOOGLE);del self.payload["propertyCurrencyVerified"];self.change_payload();self.deny()
    def test_apple_single_day_requires_omitted_granularity(self):
        self.configure(APPLE);self.change_payload(requestGranularity="DAILY");self.deny()
        self.configure(APPLE);del self.payload["requestGranularity"];self.change_payload();self.deny()
    def test_host_timezone_aliases_cannot_enter_inventory(self):
        for zone in ("localtime","posix/UTC","right/UTC","posixrules","Factory"):
            self.configure(GOOGLE);self.authority=MarketingAuthority(self.grant,replace(self.binding,time_zone=zone))
            self.calls.clear();self.deny();self.assertEqual([x[0] for x in self.calls],["authority"])
    def test_request_cannot_select_dimensions_app_or_user(self):
        for extra in ({"dimension":"userId"},{"appId":"456"},{"date":"2026-12-20"},{"userId":"private"}):
            r=self.broker().handle(self.ctx,dict(self.req,**extra))
            self.assertEqual(r.decision,Decision.INVALID_REQUEST)
        self.assertEqual(self.calls,[])
    def test_wrong_apple_identity_currency_scope_and_legacy_format(self):
        for key,value in (("providerAccountId","111"),("appId","999"),("campaignId","001"),
                          ("promotedObjectType","BUSINESS_BRAND"),("currency","EUR"),("scope","ad"),
                          ("metric","localSpend"),("definition","estimated")):
            self.configure(APPLE);self.change_payload(**{key:value});self.deny()
        self.configure(APPLE);self.report=replace(self.report,origin="apple-search-ads-v5");self.deny()
    def test_wrong_google_property_stream_app_platform_firebase_ids(self):
        for key,value in (("providerAccountId","444"),("propertyId","123"),("streamId","444"),("appId","com.other.app"),
                          ("platform","web"),("firebaseAppId","1:111:android:bb00"),("currency","USD"),
                          ("metric","activeUsers"),("scope","property_total")):
            self.configure(GOOGLE);self.change_payload(**{key:value});self.deny()
    def test_google_threshold_sample_truncation_loss_restriction_empty(self):
        for key in ("thresholded","sampled","truncated","dataLossFromOtherRow","schemaRestricted","empty"):
            self.configure(GOOGLE);self.change_payload(**{key:True});self.deny()
    def test_partial_pagination_row_count_and_missing_quality_metadata(self):
        for source in (APPLE,GOOGLE):
            for changes in ({"paginationComplete":False},{"rowCount":2},{"rowCount":True},{"unsegmented":False},{"complete":False}):
                self.configure(source);self.change_payload(**changes);self.deny()
            self.configure(source);key="paginationComplete";del self.payload[key];self.change_payload();self.deny()
    def test_strict_aggregate_counts_and_hidden_raw_fields(self):
        for value in (True,-1,1.2,"42",2**53,None):
            self.configure(APPLE);self.change_payload(total=value);self.deny()
        for key in ("userId","eventName","deviceId","country","searchTerm","age"):
            self.configure(GOOGLE);self.change_payload(**{key:"private"});self.deny()
    def test_duplicate_keys_wrong_digest_and_oversized_payload(self):
        for raw in (b'{"day":"2026-12-20","day":"2026-12-21"}',b"x"*17000,b"{}{}"):
            self.configure(APPLE);self.report=replace(self.report,payload=raw,payload_sha256=sha256(raw).digest());self.deny()
        self.configure(APPLE);self.report=replace(self.report,payload_sha256=b"0"*32);self.deny()
    def test_trusted_ingestion_provenance_required(self):
        for change in ({"daily_complete":False},{"source_verified":False},{"unsegmented":False},{"subject":"other"},
                       {"grant_generation":7},{"binding_generation":2},{"binding_sha256":b"0"*32}):
            self.configure(GOOGLE);self.report=replace(self.report,**change);self.deny()
    def test_grant_and_binding_rechecked_after_read(self):
        for changed in ("revoked","grant_generation","binding_generation","scope_remap"):
            self.configure(APPLE)
            def report(context,binding,grant):
                if changed=="revoked":self.authority=MarketingAuthority(replace(grant,active=False),binding)
                elif changed=="grant_generation":self.authority=MarketingAuthority(replace(grant,generation=9),replace(binding,grant_generation=9))
                elif changed=="binding_generation":self.authority=MarketingAuthority(grant,replace(binding,generation=4))
                else:self.authority=MarketingAuthority(grant,replace(binding,campaign_id="999"))
                return self.report
            self.deny(report=report)
    def test_expiry_during_read(self):
        def report(*_):
            self.now=NOW+121;return self.report
        self.assertEqual(self.deny(report=report).decision,Decision.RECONNECT_REQUIRED)
    def test_wrong_account_mapping_or_grant_generation_no_read(self):
        for changes in ({"tenant":"other"},{"account":"other"},{"provider_account":"0"},{"grant_generation":7},{"time_zone":"ORTZ"}):
            self.configure(APPLE);self.authority=MarketingAuthority(self.grant,replace(self.binding,**changes))
            self.calls.clear();self.deny();self.assertEqual([x[0] for x in self.calls],["authority"])
    def test_ga_invalid_zone_stream_and_firebase_binding_no_read(self):
        for changes in ({"time_zone":"Not/AZone"},{"stream_id":"0"},{"platform":"web"},{"firebase_app_id":None},{"firebase_app_id":"1:111:ios:abc"}):
            self.configure(GOOGLE);self.authority=MarketingAuthority(self.grant,replace(self.binding,**changes))
            self.calls.clear();self.deny();self.assertEqual([x[0] for x in self.calls],["authority"])
    def test_same_day_future_and_stale_report_denied(self):
        for day in ("2026-12-22","2026-12-23","2026-12-19","2026-02-30"):
            self.configure(APPLE);self.report=replace(self.report,day=day);self.change_payload(day=day);self.deny()
        self.configure(GOOGLE);self.report=replace(self.report,as_of=NOW+1);self.deny()
        self.configure(GOOGLE);self.report=replace(self.report,as_of=NOW-49*3600);self.deny()
    def test_audit_ack_required_no_result(self):
        self.audit_ok=False;self.assertEqual(self.deny().decision,Decision.UNAVAILABLE);self.assertEqual(self.audit,["OK"])
    def test_repo_failure_sanitized_and_audited(self):
        def fail(*_):raise RuntimeError("private provider data")
        r=self.deny(report=fail);self.assertEqual(r.decision,Decision.UNAVAILABLE);self.assertEqual(self.audit,["UNAVAILABLE"])
