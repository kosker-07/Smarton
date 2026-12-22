"""Synthetic exact-private-export contracts; no live provider/API use."""
import unittest
from dataclasses import replace
from datetime import datetime,timezone
from hashlib import sha256
from internal.contracts.service import Context
from internal.connectors.read_broker import Decision,Grant
from internal.connectors.store_reports import (
    APPLE,GOOGLE,APPLE_FORMAT,GOOGLE_FORMAT,APPLE_ORIGIN,GOOGLE_ORIGIN,APPLE_HEADER,GOOGLE_HEADER,
    AppBinding,AuthorizedReport,StoreReportBroker,_MAX_BYTES,_MAX_COUNT,
)

NOW=int(datetime(2026,12,23,12,tzinfo=timezone.utc).timestamp())
DAY="2026-12-22"
APPLE_DAY="2026-12-21"
APPLE_PROCESSING="2026-12-23"
APP="987654321"
PACKAGE="com.example.synthetic"
METRICS={APPLE:"firstTimeDownloads",GOOGLE:"storeListingAcquisitions"}
FORMATS={APPLE:APPLE_FORMAT,GOOGLE:GOOGLE_FORMAT}

def apple_row(*,kind="First-time Download",total="42",territory="TUR",app=APP,day=APPLE_DAY,version="1.0"):
    return (day,"Synthetic App",app,kind,version,"iPhone","18.1","App Store search","Product page","No",territory,total)
def tsv(*rows,header=APPLE_HEADER):
    return ("\t".join(header)+"\n"+"\n".join("\t".join(row) for row in rows)+"\n").encode()
def google(total="31",*,package=PACKAGE,day=DAY,header=GOOGLE_HEADER):
    return (",".join(header)+"\n"+",".join((day,package,total))+"\n").encode()

class StoreReportTests(unittest.TestCase):
    def setUp(self):
        self.context=Context("tenant-a","subject-a",True,False)
        self.bindings={s:AppBinding("tenant-a",s,"resource",a,1) for s,a in ((APPLE,APP),(GOOGLE,PACKAGE))}
        self.grants={s:Grant("tenant-a","subject-a",s,"resource",frozenset({"app:read:"+m}),True,True,NOW+600,2)
                     for s,m in METRICS.items()}
        self.reports={APPLE:self.report(APPLE,tsv(apple_row())),GOOGLE:self.report(GOOGLE,google())}
        self.calls=[];self.audits=[];self.audit_ack=True
        self.broker=StoreReportBroker(self.get_grant,self.get_binding,self.get_report,audit=self.audit,clock=lambda:NOW)

    def report(self,source,payload,**kwargs):
        binding=self.bindings[source]
        args=dict(tenant="tenant-a",subject="subject-a",source=source,account="resource",provider_app_id=binding.provider_app_id,
                  scope="app:read:"+METRICS[source],format=FORMATS[source],
                  origin=APPLE_ORIGIN if source==APPLE else GOOGLE_ORIGIN,granularity="DAILY",
                  processing_day=APPLE_PROCESSING if source==APPLE else None,
                  completed_partition=APPLE_DAY if source==APPLE else None,
                  day=APPLE_DAY if source==APPLE else DAY,as_of=NOW-3600,binding_generation=1,
                  grant_generation=2,complete=True,unfiltered=True,payload_sha256=sha256(payload).digest(),payload=payload)
        args.update(kwargs);return AuthorizedReport(**args)

    def get_grant(self,t,sub,s,a):
        self.calls.append(("grant",t,sub,s,a));return self.grants.get(s)
    def get_binding(self,t,s,a):
        self.calls.append(("binding",t,s,a));return self.bindings.get(s)
    def get_report(self,context,b,g):
        self.calls.append(("report",b.source));return self.reports[b.source]
    def audit(self,c,d):
        self.audits.append((c.tenant,c.subject,d));return self.audit_ack
    def handle(self,source,**changes):
        req=dict(action="read_authorized_aggregate",source=source,account="resource",metric=METRICS[source]);req.update(changes)
        return self.broker.handle(self.context,req)
    def rejected(self,source):
        result=self.handle(source)
        self.assertIsNone(result.data)
        self.assertIsNot(result.decision,Decision.OK)
        self.assertNotEqual(self.audits[-1][-1],"OK")

    def test_valid_apple_standard_and_google_approved_projection(self):
        self.reports[APPLE]=self.report(APPLE,tsv(apple_row(total="42"),apple_row(total="5",territory="USA"),
                                               apple_row(kind="Redownload",total="100")))
        a=self.handle(APPLE);g=self.handle(GOOGLE)
        self.assertEqual(a.data,dict(source=APPLE,scope="app",day=APPLE_DAY,asOf="2026-12-23T11:00:00Z",firstTimeDownloads=47))
        self.assertEqual(g.data,dict(source=GOOGLE,scope="app",day=DAY,asOf="2026-12-23T11:00:00Z",storeListingAcquisitions=31))
        self.assertEqual([event[0] for event in self.calls],["grant","binding","report","binding","grant"]*2)
        self.assertEqual(self.audits,[("tenant-a","subject-a","OK")]*2)

    def test_explicit_zero_not_missing_or_suppressed(self):
        for source,payload in ((APPLE,tsv(apple_row(total="0"))),(GOOGLE,google("0"))):
            self.reports[source]=self.report(source,payload)
            self.assertEqual(self.handle(source).data[METRICS[source]],0)
        for payload in (tsv(apple_row(kind="Redownload")),tsv(),tsv(apple_row(total="")),tsv(apple_row(total="Suppressed"))):
            self.reports[APPLE]=self.report(APPLE,payload);self.rejected(APPLE)
        self.reports[GOOGLE]=self.report(GOOGLE,google("Unavailable"));self.rejected(GOOGLE)

    def test_strict_apple_schema_and_duplicate_groups(self):
        extras=("Source Info","Campaign","Page Title","email","Device ID","Counts")
        for column in extras:
            self.reports[APPLE]=self.report(APPLE,tsv(apple_row()+("private",),header=APPLE_HEADER+(column,)))
            self.rejected(APPLE)
        for payload in (tsv(apple_row(),apple_row(total="1")),tsv(apple_row(app="1234")),
                        tsv(apple_row(day="2026-12-22")),tsv(apple_row(kind="Install")),
                        tsv(apple_row(total="-1")),tsv(apple_row(total="1.5")),tsv(apple_row(total="01")),
                        tsv(apple_row(total=str(_MAX_COUNT)),apple_row(total="1",territory="USA"))):
            self.reports[APPLE]=self.report(APPLE,payload);self.rejected(APPLE)

    def test_google_rejects_country_traffic_and_wrong_metric_or_day(self):
        for payload in (
            b"Date,Package name,Country,Store listing acquisitions,Store listing visitors,Store listing conversion rate\n2026-12-22,com.example.synthetic,TR,10,100,0.1\n",
            b"Date,Package name,Traffic source,Search term,UTM source,UTM campaign,Store listing acquisitions,Store listing visitors,Store listing conversion rate\n",
            google("3",header=("Date","Package name","Unique user Install Clicks")),
            google(package="com.example.other"),google(day="2026-12-21"),google("1.0"),google("-1"),
            google(str(_MAX_COUNT+1)),google("1")+f"{DAY},{PACKAGE},2\n".encode()):
            self.reports[GOOGLE]=self.report(GOOGLE,payload);self.rejected(GOOGLE)
        self.reports[GOOGLE]=self.report(GOOGLE,google(str(_MAX_COUNT)))
        self.assertEqual(self.handle(GOOGLE).data[METRICS[GOOGLE]],_MAX_COUNT)

    def test_metadata_exact_identity_scope_generation_and_hash(self):
        good=self.reports[APPLE]
        for fields in (
            dict(tenant="other"),dict(subject="another"),dict(account="other"),dict(source=GOOGLE),
            dict(provider_app_id="123"),dict(scope="app:write:listing"),dict(format=GOOGLE_FORMAT),
            dict(binding_generation=2),dict(grant_generation=3),dict(grant_generation=True),
            dict(complete=False),dict(unfiltered=False),dict(complete=1),dict(payload_sha256=b"x"*32),
            dict(day="2026-02-30"),dict(as_of=True),dict(as_of=-1),dict(as_of=NOW+1),
            dict(as_of=NOW-3*86400)):
            with self.subTest(fields=list(fields)):
                self.reports[APPLE]=replace(good,**fields);self.rejected(APPLE)

    def test_apple_final_partition_not_provisional_or_inferred_from_retrieval(self):
        good=self.reports[APPLE]
        self.assertEqual(self.handle(APPLE).data[METRICS[APPLE]],42)
        for changes in (dict(processing_day="2026-12-22"),dict(processing_day=APPLE_DAY),
                        dict(processing_day=None),dict(completed_partition="2026-12-22"),
                        dict(completed_partition=None),dict(granularity="WEEKLY"),
                        dict(origin="apple-analytics-detailed"),dict(processing_day="2026-12-24")):
            self.reports[APPLE]=replace(good,**changes);self.rejected(APPLE)
        for event_day in ("2026-12-22","2026-12-23"):
            self.reports[APPLE]=self.report(APPLE,tsv(apple_row(day=event_day)),day=event_day,
                completed_partition=event_day,processing_day=APPLE_PROCESSING)
            self.rejected(APPLE)  # complete=True cannot make a provisional day final

    def test_google_delayed_cloud_and_segmented_origin_stay_blocked(self):
        good=self.reports[GOOGLE]
        self.reports[GOOGLE]=replace(good,origin="play-cloud-storage-monthly");self.rejected(GOOGLE)
        for day in ("2026-12-20","2026-12-16"):  # three/seven days after report day
            self.reports[GOOGLE]=self.report(GOOGLE,google(day=day),day=day)
            self.rejected(GOOGLE)
        self.reports[GOOGLE]=good
        self.assertEqual(self.handle(GOOGLE).data[METRICS[GOOGLE]],31)

    def test_provenance_and_size_bounds(self):
        for payload in (b"\xff\xfe",b"x"*(_MAX_BYTES+1),b"\xef\xbb\xbf"+tsv(apple_row()),
                        tsv(apple_row(total="1\x00")),tsv(apple_row(territory="ALL")),tsv(apple_row()[:1]+("x"*257,)+apple_row()[2:]),
                        tsv(apple_row()[:1]+('"line\nbreak"',)+apple_row()[2:])):
            self.reports[APPLE]=self.report(APPLE,payload);self.rejected(APPLE)
        self.reports[APPLE]=self.report(APPLE,tsv(*(apple_row(territory="TUR",version=str(i)) for i in range(10001))))
        self.rejected(APPLE)

    def test_broker_authoritative_freshness_and_binding_id(self):
        old_day="2026-12-19"
        self.reports[APPLE]=self.report(APPLE,tsv(apple_row(day=old_day)),day=old_day,as_of=NOW-49*3600,
            processing_day="2026-12-21",completed_partition=old_day)
        self.assertEqual(self.handle(APPLE).decision,Decision.STALE)
        self.bindings[GOOGLE]=replace(self.bindings[GOOGLE],provider_app_id="https://private.example")
        self.rejected(GOOGLE)

    def test_no_grant_or_write_or_bad_request_never_loads_report(self):
        self.grants[APPLE]=replace(self.grants[APPLE],active=False)
        self.assertEqual(self.handle(APPLE).decision,Decision.RECONNECT_REQUIRED)
        self.assertEqual(self.handle(GOOGLE,action="write").decision,Decision.WRITE_DENIED)
        self.assertEqual(self.handle(GOOGLE,metric="deviceInstalls").decision,Decision.INVALID_REQUEST)
        self.assertEqual(self.handle(GOOGLE,token="private").decision,Decision.INVALID_REQUEST)
        self.assertFalse(any(call[0] in ("report","binding") for call in self.calls))

    def test_cross_tenant_binding_and_generation_change(self):
        self.bindings[APPLE]=replace(self.bindings[APPLE],tenant="other")
        self.rejected(APPLE)
        self.assertFalse(any(call[0]=="report" for call in self.calls))
        self.bindings[APPLE]=replace(self.bindings[APPLE],tenant="tenant-a")
        def replaced(ctx,b,g):
            self.bindings[APPLE]=replace(b,generation=2)
            return self.reports[APPLE]
        broker=StoreReportBroker(self.get_grant,self.get_binding,replaced,audit=self.audit,clock=lambda:NOW)
        result=broker.handle(self.context,dict(action="read_authorized_aggregate",source=APPLE,account="resource",metric=METRICS[APPLE]))
        self.assertIsNone(result.data);self.assertIsNot(result.decision,Decision.OK)

    def test_grant_revoked_during_read_and_failed_audit(self):
        def revoked(ctx,b,g):
            self.grants[APPLE]=replace(g,active=False)
            return self.reports[APPLE]
        broker=StoreReportBroker(self.get_grant,self.get_binding,revoked,audit=self.audit,clock=lambda:NOW)
        req=dict(action="read_authorized_aggregate",source=APPLE,account="resource",metric=METRICS[APPLE])
        self.assertEqual(broker.handle(self.context,req).decision,Decision.RECONNECT_REQUIRED)
        self.audit_ack=False
        result=self.handle(GOOGLE);self.assertEqual(result.decision,Decision.UNAVAILABLE);self.assertIsNone(result.data)

    def test_untrusted_context_and_repo_failure_fail_closed(self):
        bad=Context("tenant-a","subject-a",False,False)
        result=self.broker.handle(bad,dict(action="read_authorized_aggregate",source=APPLE,account="resource",metric=METRICS[APPLE]))
        self.assertEqual(result.decision,Decision.UNAUTHORIZED);self.assertEqual(self.calls,[])
        def broken(*args):raise ValueError("private raw report reference")
        broker=StoreReportBroker(self.get_grant,self.get_binding,broken,audit=self.audit,clock=lambda:NOW)
        result=broker.handle(self.context,dict(action="read_authorized_aggregate",source=APPLE,account="resource",metric=METRICS[APPLE]))
        self.assertEqual(result.decision,Decision.UNAVAILABLE);self.assertIsNone(result.data)
        self.assertNotIn("private",repr(result))
