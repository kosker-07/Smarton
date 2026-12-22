"""Strict request and DTO validation, synthetic fixture only."""
from dataclasses import replace
from datetime import date
from io import BytesIO
from unittest.mock import Mock,patch
import json,unittest
from internal.contracts.service import Context,Response,Service,Submission
from internal.contracts.http_boundary import HttpBoundary
from internal.budget.report import ReportScope,project
from internal.budget.http_adapter import BudgetHttpAdapter

PATH="/v1/budgets/operating/2026-12-01/USD"
TOKEN="fixture-opaque-session-a12345"
ORIGIN="https://fixture.invalid"
CTX=Context("tenant","reader",True)
SCOPE=ReportScope("tenant","reader","fixture-grant",1,"operating",date(2026,12,1),"USD")
REPORT=project(SCOPE,(100,17,3,7,1,80))

class HttpBudgetTests(unittest.TestCase):
    def setUp(self):
        self.reader=Mock(return_value=Response(200,REPORT))
        self.verify=Mock(return_value=CTX)
    def request(self,path=PATH,method="GET",headers=None,query="",body=b"",service=None,token=TOKEN):
        service=service or Service(lambda *_:Response(404),lambda *_:Submission.DENIED,lambda:True,lambda:True,budget_report=self.reader)
        env={"REQUEST_METHOD":method,"PATH_INFO":path,"QUERY_STRING":query,"CONTENT_LENGTH":str(len(body)),
             "wsgi.input":BytesIO(body),"HTTP_ORIGIN":ORIGIN,**(headers or {})}
        if token:env["HTTP_AUTHORIZATION"]="Bearer "+token
        result=[]
        out=HttpBoundary(service,self.verify,ORIGIN)(env,lambda st,hs:result.append((st,dict(hs))))
        self.assertEqual(result[0][1]["Cache-Control"],"no-store")
        return int(result[0][0].split()[0]),json.loads(b"".join(out))
    def test_exact_route_success_rechecks_session(self):
        self.assertEqual(self.request(),(200,REPORT))
        self.reader.assert_called_once_with(CTX,"operating",date(2026,12,1),"USD")
        self.assertEqual(self.verify.call_count,2)
    def test_expired_revoked_or_changed_during_read_no_output(self):
        for after,status in ((None,401),(replace(CTX,tenant="other"),403),(replace(CTX,mfa=False),403)):
            self.verify.side_effect=[CTX,after]
            self.assertEqual(self.request(),(status,{}))
    def test_route_shape_and_no_grant_input(self):
        for path in ("/v1/budgets/ads/2026-12-02/USD",PATH+"/grant",PATH.replace("USD","JPY"),PATH.replace("2026","1999"),
                     PATH.replace("12-01","13-01"),PATH.replace("operating","ad")):
            self.assertEqual(self.request(path),(400,{}))
        for header in ("HTTP_X_GRANT","HTTP_X_GRANT_ID","HTTP_X_GRANT_GENERATION","HTTP_X_BUDGET_GRANT","HTTP_X_TENANT"):
            self.assertEqual(self.request(headers={header:"forged"}),(400,{}))
        self.assertEqual(self.request(query="grant_id=forged"),(400,{}))
        self.assertEqual(self.request(body=b"x"),(400,{}))
        self.assertEqual(self.request(method="POST"),(405,{}))
        self.assertEqual(self.request(token=None),(401,{}))
        self.reader.assert_not_called()
    def test_default_disabled_and_denied_no_fake_zero(self):
        disabled=Service(lambda *_:Response(404),lambda *_:Submission.DENIED,lambda:True,lambda:True)
        self.assertEqual(self.request(service=disabled),(503,{}))
        self.reader.return_value=Response(403,{"private":"never"})
        self.assertEqual(self.request(),(403,{}))
        self.reader.return_value=Response(503,{"private":"never"})
        self.assertEqual(self.request(),(503,{}))
    def test_strict_dto_rejects_extra_identity_and_mismatch(self):
        for changed in (dict(REPORT,tenant="other"),dict(REPORT,capMinor=2**53),dict(REPORT,unknownHeldMinor=18),
                        dict(REPORT,availableMinor=81),dict(REPORT,currency="EUR"),dict(REPORT,periodStart="2027-01-01"),
                        dict(REPORT,schemaVersion=True),dict(REPORT,unknownHoldCount=True),dict(REPORT,settledMinor=-1)):
            self.reader.return_value=Response(200,changed)
            self.assertEqual(self.request(),(503,{}))
    def test_trusted_resolver_must_match_server_context(self):
        connections=Mock();resolve=Mock(return_value=replace(SCOPE,tenant="other"))
        adapter=BudgetHttpAdapter(connections,resolve,expected_database="test",fixture_mode=True)
        self.assertEqual(adapter.read(CTX,"operating",SCOPE.period,"USD"),Response(403))
        connections.assert_not_called()
        disabled=BudgetHttpAdapter(connections,resolve,expected_database="test")
        self.assertEqual(disabled.read(CTX,"operating",SCOPE.period,"USD"),Response(503))
        self.assertEqual(resolve.call_count,1)
        resolve.return_value=SCOPE
        with patch("internal.budget.http_adapter.BudgetReportRepository") as repo:
            repo.return_value.read.return_value=REPORT
            self.assertEqual(adapter.read(CTX,"operating",SCOPE.period,"USD"),Response(200,REPORT))
            repo.assert_called_once_with(connections,SCOPE,expected_database="test",fixture_mode=True)
            repo.return_value.read.assert_called_once_with(SCOPE)
