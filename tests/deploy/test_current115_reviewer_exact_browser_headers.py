"""Disposable local browser compatibility proof: exact synthetic origins and original header contract."""
from datetime import datetime,timedelta,timezone
from hashlib import sha256
from http.server import BaseHTTPRequestHandler,HTTPServer
from pathlib import Path
from threading import Thread
import base64,ssl,tempfile,unittest
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from playwright.sync_api import sync_playwright
from internal.runtime import current115_metadata_reviewer_fixture_http as http
ROOT=Path(__file__).resolve().parents[2]
OLD_CSP="default-src 'none'; form-action 'self'; frame-ancestors 'none'"
NEW_CSP="default-src 'none'; form-action 'self' "+http.ISSUER+"/protocol/openid-connect/auth; frame-ancestors 'none'"
REDIRECT=http.ISSUER+"/protocol/openid-connect/auth?fixture=synthetic"
class Case(unittest.TestCase):
    def test_actual_browser_original_and_corrected_header_contract(self):
        source=(ROOT/"internal/runtime/current115_metadata_reviewer_fixture_http.py").read_text()
        self.assertIn('origin==UI_ORIGIN and content_type=="application/x-www-form-urlencoded"',source)
        self.assertIn('need(reply.location==ACTION_PATH or reply.location.startswith(ISSUER+"/protocol/openid-connect/auth?"))',source)
        self.assertIn('("Referrer-Policy","same-origin")',source);self.assertIn('"default-src \'none\'; form-action \'self\' "+ISSUER+"/protocol/openid-connect/auth; frame-ancestors \'none\'"',source)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
            subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,http.UI_HOST)])
            now=datetime.now(timezone.utc)
            cert=(x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(minutes=10)).add_extension(x509.SubjectAlternativeName([x509.DNSName(http.UI_HOST),x509.DNSName(http.ISSUER_HOST)]),critical=False).sign(key,hashes.SHA256()))
            (root/"cert").write_bytes(cert.public_bytes(serialization.Encoding.PEM));(root/"key").write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
            pin=base64.b64encode(sha256(key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_cert_chain(root/"cert",root/"key")
            events=[];state={"ref":"no-referrer","csp":OLD_CSP,"redirect":REDIRECT,"enforce":True}
            class Handler(BaseHTTPRequestHandler):
                def log_message(self,*a):pass
                def reply(self,status,body=b"",location=None):
                    self.send_response(status)
                    for k,v in (("Content-Type","text/html; charset=utf-8"),("Content-Length",str(len(body))),("Cache-Control","no-store"),("Referrer-Policy",state["ref"]),("X-Content-Type-Options","nosniff"),("Content-Security-Policy",state["csp"]),("X-SMARTON-REVIEW-STATE","HOLD" if status==403 else "STEP_UP_REQUIRED"),("Connection","close")):self.send_header(k,v)
                    if location:self.send_header("Location",location)
                    self.end_headers();self.wfile.write(body)
                def do_GET(self):
                    if self.headers.get("Host")==http.ISSUER_HOST:
                        events.append("issuer_reached");self.reply(200,b"<p>Exact local issuer</p>");return
                    self.reply(200,('<form method="POST" action="'+http.ACTION_PATH+'"><input name="choice" value="synthetic"><button>Approve</button></form>').encode())
                def do_POST(self):
                    origin=self.headers.get("Origin");content_type=self.headers.get("Content-Type");self.rfile.read(int(self.headers["Content-Length"]))
                    matched=origin==http.UI_ORIGIN and content_type=="application/x-www-form-urlencoded"
                    events.append("origin_match" if matched else "origin_null" if origin=="null" else "origin_other")
                    if matched and state["enforce"] and not (state["redirect"]==http.ACTION_PATH or state["redirect"].startswith(http.ISSUER+"/protocol/openid-connect/auth?")):
                        events.append("exact_server_redirect_guard_refused");self.close_connection=True;return
                    self.reply(303,location=state["redirect"]) if matched else self.reply(403,b"<p>Denied</p>")
            servers=[HTTPServer((ip,443),Handler) for ip in ("127.0.0.1","127.0.0.2")]
            for s in servers:s.socket=ctx.wrap_socket(s.socket,server_side=True);Thread(target=s.serve_forever,daemon=True).start()
            try:
                with sync_playwright() as pw:
                    browser=pw.chromium.launch(headless=True,chromium_sandbox=True,args=["--no-proxy-server","--host-resolver-rules=MAP "+http.UI_HOST+" 127.0.0.1, MAP "+http.ISSUER_HOST+" 127.0.0.2, MAP * ~NOTFOUND","--ignore-certificate-errors-spki-list="+pin])
                    try:
                        for ref,csp,expected,reach,redirect,enforce in [("no-referrer",OLD_CSP,"origin_null",False,REDIRECT,True),("same-origin",OLD_CSP,"origin_match",False,REDIRECT,True),("same-origin",NEW_CSP,"origin_match",True,REDIRECT,True),("same-origin",NEW_CSP,"origin_match",True,http.ISSUER+"/protocol/openid-connect/other",False),("same-origin",NEW_CSP,"origin_match",False,http.ISSUER+"/protocol/openid-connect/other",True)]:
                            state.update(ref=ref,csp=csp,redirect=redirect,enforce=enforce);events.clear();context=browser.new_context()
                            try:
                                page=context.new_page()
                                page.route("**/*",lambda route:route.continue_() if route.request.url.startswith((http.UI_ORIGIN+"/",http.ISSUER+"/")) else route.abort())
                                page.goto(http.UI_ORIGIN+http.ACTION_PATH)
                                try:
                                    page.get_by_role("button",name="Approve").click(timeout=3000)
                                    if reach:page.get_by_text("Exact local issuer").wait_for(timeout=3000)
                                except Exception:
                                    if reach:raise
                                self.assertIn(expected,events);self.assertEqual("issuer_reached" in events,reach)
                                self.assertEqual(events.count(expected),1)
                                refused=redirect!=REDIRECT and enforce
                                self.assertEqual("exact_server_redirect_guard_refused" in events,refused)
                                print("EXACT_LOCAL_CHROMIUM_FORM",expected,"issuer_reached",reach,"server_redirect_guard",enforce,"alternate_path",redirect!=REDIRECT,"server_refused",refused,flush=True)
                            finally:context.close()
                    finally:browser.close()
            finally:
                for s in servers:s.shutdown();s.server_close()
if __name__=="__main__":unittest.main(verbosity=2)
