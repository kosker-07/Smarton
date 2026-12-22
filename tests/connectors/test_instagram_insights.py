"""Synthetic bounded account-reach projection, no actual Meta access."""
from dataclasses import replace
from datetime import date,datetime,time,timedelta,timezone
from hashlib import sha256
import json
import unittest
from zoneinfo import ZoneInfo

from internal.contracts.service import Context
from internal.connectors.read_broker import Grant,Decision
from internal.connectors.instagram_insights import (
    SOURCE,SCOPE,FORMAT,ORIGIN,VERSION,RESULT_SCHEMA,READ_PERMISSIONS,InstagramProfile,InstagramPermission,
    InstagramReport,InstagramReachBroker,_MAX_COUNT,_MAX_PAYLOAD,
)
NOW=int(datetime(2026,12,23,12,tzinfo=timezone.utc).timestamp())
DAY="2026-12-22"
PROFILE="17840000000000001"
META_APP="100000001"
LINKED_PAGE="100000002"

def window(day,zone):
    start=date.fromisoformat(day)
    z=ZoneInfo(zone)
    return (int(datetime.combine(start,time.min,tzinfo=z).timestamp()),
            int(datetime.combine(start+timedelta(days=1),time.min,tzinfo=z).timestamp()))

class InstagramTests(unittest.TestCase):
    def setUp(self):
        self.now=NOW
        self.context=Context("tenant-a","subject-a",True,False)
        self.profile=InstagramProfile("tenant-a","account",PROFILE,1,"BUSINESS","UTC",VERSION,META_APP,LINKED_PAGE)
        self.permission=InstagramPermission("tenant-a","subject-a","account",PROFILE,"facebook_login",
            READ_PERMISSIONS,3,True,True,NOW+900,NOW-10,META_APP,LINKED_PAGE)
        self.grant=Grant("tenant-a","subject-a",SOURCE,"account",frozenset({SCOPE}),True,True,NOW+600,5)
        self.report=self.make_report()
        self.calls=[];self.audits=[];self.audit_ack=True
        self.broker=self.build()
    def make_report(self,*,day=DAY,as_of=None,value=42,payload=None,**overrides):
        start,end=window(day,self.profile.reporting_timezone)
        raw=payload if payload is not None else json.dumps(dict(profile_id=self.profile.provider_account_id,
              metric="reach",period="day",start=start,end=end,value=value),separators=(",",":")).encode()
        args=dict(tenant=self.context.tenant,subject=self.context.subject,source=SOURCE,account=self.profile.account,
                  provider_account_id=self.profile.provider_account_id,scope=SCOPE,format=FORMAT,origin=ORIGIN,
                  api_version=self.profile.api_version,reporting_timezone=self.profile.reporting_timezone,
                  meta_app_id=self.profile.meta_app_id,linked_page_id=self.profile.linked_page_id,
                  day=day,as_of=self.now-1 if as_of is None else as_of,window_start=start,window_end=end,
                  binding_generation=self.profile.generation,permission_generation=self.permission.generation,
                  grant_generation=self.grant.generation,complete=True,unsegmented=True,payload_sha256=sha256(raw).digest(),
                  payload=raw)
        args.update(overrides)
        return InstagramReport(**args)
    def get_grant(self,*args):
        self.calls.append("grant");return self.grant
    def get_profile(self,*args):
        self.calls.append("profile");return self.profile
    def get_permission(self,*args):
        self.calls.append("permission");return self.permission
    def get_report(self,*args):
        self.calls.append("report");return self.report
    def audit(self,c,d):
        self.audits.append((c.tenant,c.subject,d));return self.audit_ack
    def build(self,report_loader=None,permission_loader=None):
        return InstagramReachBroker(self.get_grant,self.get_profile,permission_loader or self.get_permission,
                                   report_loader or self.get_report,audit=self.audit,clock=lambda:self.now)
    def handle(self,broker=None,**changes):
        req=dict(action="read_authorized_aggregate",source=SOURCE,account="account",metric="reach")
        req.update(changes)
        return (broker or self.broker).handle(self.context,req)
    def reject(self,broker=None,**changes):
        result=self.handle(broker,**changes)
        self.assertIsNone(result.data);self.assertIsNot(result.decision,Decision.OK)

    def test_exact_reach_mapping_and_both_permission_checks(self):
        answer=self.handle()
        self.assertEqual(answer.data,dict(source=SOURCE,scope="profile",day=DAY,asOf="2026-12-23T11:59:59Z",reach=42,
                   schemaVersion=RESULT_SCHEMA,reportingTimeZone="UTC",windowStart="2026-12-22T00:00:00Z",windowEnd="2026-12-23T00:00:00Z"))
        self.assertEqual(self.calls,["grant","profile","permission","report","grant","profile","permission"])
        self.assertEqual(self.audits,[("tenant-a","subject-a","OK")])
        for n in (0,_MAX_COUNT):
            self.report=self.make_report(value=n)
            self.assertEqual(self.handle().data["reach"],n)

    def test_time_zone_exact_daily_window_and_dst(self):
        self.profile=replace(self.profile,reporting_timezone="America/Los_Angeles")
        self.report=self.make_report()
        self.assertEqual(self.report.window_end,int(datetime(2026,12,23,8,tzinfo=timezone.utc).timestamp()))
        data=self.handle().data
        self.assertEqual(data["day"],DAY)
        self.assertEqual((data["schemaVersion"],data["reportingTimeZone"],data["windowStart"],data["windowEnd"]),
                         (RESULT_SCHEMA,"America/Los_Angeles","2026-12-22T08:00:00Z","2026-12-23T08:00:00Z"))
        self.assertNotIn("meta_app_id",data);self.assertNotIn("linked_page_id",data)
        for day,hours in (("2026-03-08",23),("2026-11-01",25)):
            start,end=window(day,"America/Los_Angeles")
            self.now=end+60
            self.grant=replace(self.grant,expires_at=self.now+600)
            self.permission=replace(self.permission,checked_at=self.now-10,expires_at=self.now+900)
            self.report=self.make_report(day=day)
            self.assertEqual(end-start,hours*3600)
            exact=self.handle().data
            self.assertEqual(exact["reach"],42)
            self.assertEqual(exact["reportingTimeZone"],"America/Los_Angeles")
            self.assertEqual((exact["windowStart"],exact["windowEnd"]),
                (datetime.fromtimestamp(start,timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                 datetime.fromtimestamp(end,timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")))
            # Even with an internally consistent digest/payload, relabeling
            # a DST bucket as exactly 24 hours is not the provider reporting day.
            raw=json.loads(self.report.payload);raw["end"]=start+86400
            payload=json.dumps(raw).encode()
            self.report=replace(self.report,window_end=start+86400,payload=payload,payload_sha256=sha256(payload).digest())
            self.reject()

    def test_today_unfinished_and_stale_window_denied(self):
        self.report=self.make_report(day="2026-12-23")
        self.reject() # still ongoing, even though complete flag asserted true
        self.report=self.make_report(day="2026-12-20")
        self.reject()
        self.report=self.make_report(day="2026-12-20",as_of=NOW-49*3600)
        self.reject()
        self.report=self.make_report(as_of=NOW+1)
        self.reject()

    def test_strict_payload_no_raw_api_paging_tokens_breakdowns_or_media(self):
        good=json.loads(self.report.payload)
        for changes in (dict(profile_id="17840000000099999"),dict(metric="impressions"),dict(metric="media_reach"),
                        dict(period="lifetime"),dict(period="week"),dict(value=-1),dict(value=True),dict(value=1.2),
                        dict(value=_MAX_COUNT+1),dict(value=None),dict(start=good["start"]+1),
                        dict(end=good["end"]-1),dict(paging={"next":"private-token"}),dict(breakdowns=[]),
                        dict(username="private"),dict(access_token="private"),dict(media_id="1234")):
            with self.subTest(fields=list(changes)):
                self.report=self.make_report(payload=json.dumps(dict(good,**changes)).encode());self.reject()
        for raw in (b"{}",b'{"value":1,"value":2}',b"\xff",b"x"*(_MAX_PAYLOAD+1),
                    b'{"data":[{"name":"reach","period":"day","values":[{"value":42}]}]}',
                    b'{"data":[]}',b'{"error":{"message":"private"}}'):
            self.report=self.make_report(payload=raw);self.reject()

    def test_report_scope_provenance_and_all_generations(self):
        good=self.report
        for changes in (dict(tenant="other"),dict(subject="other"),dict(account="other"),
                        dict(provider_account_id="123"),dict(source="apple_ads"),dict(scope="media:read:reach"),
                        dict(format="raw"),dict(origin="meta-ig-media-insights"),dict(api_version="v1.0"),
                        dict(reporting_timezone="UTC+8"),dict(meta_app_id="9001"),dict(linked_page_id="9002"),dict(binding_generation=2),dict(permission_generation=4),
                        dict(grant_generation=6),dict(grant_generation=True),dict(complete=False),dict(unsegmented=False),
                        dict(complete=1),dict(payload_sha256=b"0"*32),dict(day="2026-02-30"),dict(window_end=True)):
            with self.subTest(fields=list(changes)):
                self.report=replace(good,**changes);self.reject()

    def test_missing_expired_or_overbroad_provider_permission_no_report(self):
        good=self.permission
        for changes in (dict(active=False),dict(endpoint_verified=False),dict(generation=True),
                        dict(granted_permissions=READ_PERMISSIONS-{"instagram_manage_insights"}),
                        dict(granted_permissions=READ_PERMISSIONS|{"instagram_content_publish"}),
                        dict(granted_permissions=READ_PERMISSIONS|{"instagram_manage_messages"}),
                        dict(login_flow="instagram_login"),dict(tenant="other"),dict(subject="other"),
                        dict(provider_account_id="123"),dict(meta_app_id="9001"),dict(linked_page_id="9002"),dict(account="other"),dict(expires_at=NOW),
                        dict(checked_at=NOW-301),dict(checked_at=NOW+1)):
            self.calls.clear();self.permission=replace(good,**changes);self.reject()
            self.assertNotIn("report",self.calls)
        self.permission=None;self.calls.clear();self.reject();self.assertNotIn("report",self.calls)

    def test_wrong_profile_or_logical_grant_no_report(self):
        good=self.profile
        for changes in (dict(tenant="other"),dict(account="other"),dict(professional_type="PERSONAL"),
                        dict(provider_account_id="username"),dict(meta_app_id="invalid"),dict(linked_page_id="invalid"),dict(api_version="unknown"),dict(reporting_timezone="unknown"),
                        dict(generation=0)):
            self.calls.clear();self.profile=replace(good,**changes);self.reject()
            self.assertNotIn("report",self.calls)
        self.profile=good;self.calls.clear();self.grant=replace(self.grant,active=False)
        self.assertEqual(self.handle().decision,Decision.RECONNECT_REQUIRED);self.assertNotIn("report",self.calls)

    def test_mid_read_permission_revocation_change_expiry_and_profile_change(self):
        goodperm=self.permission;goodprofile=self.profile
        for changed in (replace(goodperm,active=False),replace(goodperm,generation=4),replace(goodperm,linked_page_id="9001"),
                        replace(goodperm,expires_at=NOW),replace(goodperm,granted_permissions=READ_PERMISSIONS|{"instagram_manage_comments"}),
                        replace(goodperm,checked_at=NOW-20)):
            self.permission=goodperm
            def update(*args):
                self.permission=changed;return self.report
            self.reject(self.build(report_loader=update))
        self.permission=goodperm
        def remap(*args):
            self.profile=replace(goodprofile,generation=2);return self.report
        self.reject(self.build(report_loader=remap))
        self.profile=goodprofile
        def refreshed(*args):
            self.permission=replace(goodperm,checked_at=NOW-1);return self.report
        self.assertEqual(self.handle(self.build(report_loader=refreshed)).data["reach"],42)

    def test_mid_read_logical_grant_revocation_and_audit_failure(self):
        original=self.grant
        def revoked(*args):
            self.grant=replace(original,active=False);return self.report
        self.reject(self.build(report_loader=revoked))
        self.grant=original;self.audit_ack=False
        self.assertEqual(self.handle().decision,Decision.UNAVAILABLE);self.assertIsNone(self.handle().data)

    def test_no_media_publish_outreach_random_source_or_untrusted_context(self):
        self.assertEqual(self.handle(metric="mediaReach").decision,Decision.INVALID_REQUEST)
        for action in ("publish","request_publish","send_dm","read_public_source","write"):
            self.assertEqual(self.handle(action=action).decision,Decision.WRITE_DENIED)
        self.assertEqual(self.handle(media_id="1234").decision,Decision.INVALID_REQUEST)
        self.assertFalse(any(c in ("report","permission") for c in self.calls))
        self.context=replace(self.context,mfa=False)
        self.assertEqual(self.handle().decision,Decision.UNAUTHORIZED)

    def test_repository_failure_contains_no_raw_provider_error(self):
        def broken(*args):raise ValueError("private provider token")
        answer=self.handle(self.build(report_loader=broken))
        self.assertEqual(answer.decision,Decision.UNAVAILABLE)
        self.assertNotIn("private",repr(answer));self.assertIsNone(answer.data)
