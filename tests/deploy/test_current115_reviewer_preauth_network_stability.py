"""Actual isolated pre-auth stability only; no authenticating issuer/credentials.
Uses a dummy private HTTPS 404 root and exact hardened browser resolver/pins.
No claim, app role, metadata scope/decision, real provider or production.
"""
import contextlib,io,json,os,secrets,subprocess,tempfile,time,unittest
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit
import current115_native_reviewer_e2e_host as host
import current115_native_metadata_reviewer_browser as browser
from customer_current115_native_stack_ci import cert,certificate_pin
PYTHON="python@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e"
def cmd(*args):
    return subprocess.run(args,check=True,capture_output=True,timeout=180).stdout
def require_probe():
    assert os.geteuid()!=0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton"
    assert os.getenv("SMARTON_REVIEWER_PREAUTH_NETWORK_PROBE_ONLY")=="yes" and host.REVIEWED_E2E_PINS==() and browser.PROFILE_PINS==()
class Stability(unittest.TestCase):
    def test_bounded_unstable_bad_health_expired_no_browser(self):
        calls=[]
        def changing(deadline):
            calls.append(1);return {"digest":("a" if len(calls)%2 else "b")*64,"tentative_addresses":0,"dadfailed_addresses":0}
        with contextlib.redirect_stdout(io.StringIO()) as out,self.assertRaises(host.Hold):
            host.preauth_network_stability(operator_until=int(time.time())+30,preparation_until=time.time()+2.0,health=lambda:True,snapshot=changing)
        self.assertLessEqual(len(calls),20)
        self.assertEqual(json.loads(out.getvalue())["category"],"topology_unstable")
        calls.clear()
        with contextlib.redirect_stdout(io.StringIO()) as out,self.assertRaises(host.Hold):
            host.preauth_network_stability(operator_until=int(time.time())+30,preparation_until=time.time()+25,health=lambda:False,snapshot=changing)
        self.assertEqual(calls,[]);self.assertEqual(json.loads(out.getvalue())["category"],"health_refused")
        with contextlib.redirect_stdout(io.StringIO()),self.assertRaises(host.Hold):
            host.preauth_network_stability(operator_until=int(time.time())-1,preparation_until=time.time()+2.0,health=lambda:True,snapshot=changing)
        self.assertEqual(calls,[])
    def test_tentative_and_failed_duplicate_address_detection_never_stable(self):
        base={"family":"inet6","local":"fe80::1","prefixlen":64,"scope":"link"}
        for z,expected in [(dict(base,tentative=True),(True,False)),(dict(base,flags=["tentative"]),(True,False)),(dict(base,optimistic=True),(True,False)),(dict(base,dadfailed=True),(False,True)),(base,(False,False))]:
            _,tentative,dadfailed=host.address_observation(z);self.assertEqual((tentative,dadfailed),expected)
        for tentative,dadfailed in ((1,0),(0,1)):
            def unsettled(deadline):return {"digest":"a"*64,"tentative_addresses":tentative,"dadfailed_addresses":dadfailed}
            with contextlib.redirect_stdout(io.StringIO()) as out,self.assertRaises(host.Hold):
                host.preauth_network_stability(operator_until=int(time.time())+30,preparation_until=time.time()+2,health=lambda:True,snapshot=unsettled)
            report=json.loads(out.getvalue())
            self.assertEqual(report["stable_samples"],0);self.assertGreater(report["tentative_samples"]+report["dadfailed_samples"],0)
    def test_actual_owned_network_change_stability_and_hardened_unauthenticated_browser(self):
        require_probe()
        before=host.preauth_network_snapshot(time.monotonic()+4)
        token=secrets.token_hex(8);prefix="smarton-preauth-network-"+token;net1=prefix+"-one";net2=prefix+"-two";app=prefix+"-https"
        key="smarton.scratch.preauth-network";reserved=[]
        p=SimpleNamespace(cmd=cmd);a,b=host.private_subnets(p)
        ip=str(a.network_address+10);idp_ip=str(a.network_address+11)
        try:
            for name,subnet in ((net1,a),(net2,b)):
                self.assertIsNone(host.inspect_resource("network",name));reserved.append(("network",name))
                cmd("docker","network","create","--internal","--subnet",str(subnet),"--label",key+"="+token,name)
            after=host.preauth_network_snapshot(time.monotonic()+4)
            self.assertNotEqual(before,after)
            print("ACTUAL_DISPOSABLE_NETWORK_TOPOLOGY_CHANGE_OBSERVED_NOT_PRIOR_CAUSE",flush=True)
            with tempfile.TemporaryDirectory(prefix=prefix+"-") as td:
                work=Path(td);ui=cert(work,"ui","metadata-reviewer.smarton.invalid");idp=cert(work,"idp","identity.metadata-reviewer.smarton.invalid")
                script=work/"server.py";script.write_text("""import ssl
from http.server import HTTPServer,BaseHTTPRequestHandler
class H(BaseHTTPRequestHandler):
 def do_GET(self):
  self.send_response(404);self.send_header('Content-Length','0');self.end_headers()
 def log_message(self,*args):pass
srv=HTTPServer(('0.0.0.0',443),H)
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain('/fixture/ui/server.pem','/fixture/ui/server.key')
srv.socket=ctx.wrap_socket(srv.socket,server_side=True);srv.serve_forever()
""")
                self.assertIsNone(host.inspect_resource("container",app));reserved.append(("container",app))
                cmd("docker","run","-d","--name",app,"--network",net1,"--ip",ip,"--label",key+"="+token,
                    "--read-only","--cap-drop","ALL","--security-opt","no-new-privileges:true","--sysctl","net.ipv4.ip_unprivileged_port_start=0",
                    "--user",f"{os.geteuid()}:{os.getegid()}","--mount","type=bind,source="+str(work)+",target=/fixture,readonly",PYTHON,"python","-B","/fixture/server.py")
                # Last fixture network attachment occurs BEFORE stability/auth.
                cmd("docker","network","connect",net2,app)
                def health(ca=ui[0]):
                    q=subprocess.run(["curl","--noproxy","*","-sS","--max-time","3","--cacert",str(ca),"--resolve","metadata-reviewer.smarton.invalid:443:"+ip,"-o","/dev/null","-w","%{http_code}","https://metadata-reviewer.smarton.invalid/"],capture_output=True,timeout=4)
                    return q.returncode==0 and q.stdout==b"404"
                host.wait(health,until=time.time()+20)
                host.preauth_network_stability(operator_until=int(time.time())+30,preparation_until=time.time()+25,health=health)
                with self.assertRaises(host.Hold):host.preauth_network_stability(operator_until=int(time.time())+30,preparation_until=time.time()+25,health=lambda:health(idp[0]))
                from playwright.sync_api import sync_playwright
                blocked=[]
                def allowed(route):
                    url=urlsplit(route.request.url)
                    if url.scheme=="https" and url.netloc in (browser.UI,browser.IDP):route.continue_()
                    else:blocked.append(True);route.abort()
                with sync_playwright() as pw:
                    chrome=pw.chromium.launch(headless=True,chromium_sandbox=True,args=["--ignore-certificate-errors-spki-list="+certificate_pin(idp[1])+","+certificate_pin(ui[1]),"--host-resolver-rules=MAP "+browser.IDP+" "+idp_ip+",MAP "+browser.UI+" "+ip+",MAP * ~NOTFOUND"])
                    try:
                        ctx=chrome.new_context(service_workers="block",locale="en-GB");ctx.route("**/*",allowed);page=ctx.new_page();page.set_default_timeout(10000)
                        browser.preauth_ui_health(page,blocked)
                        self.assertFalse(blocked)
                    finally:chrome.close()
                item=host.inspect_resource("container",app)
                self.assertFalse(item["HostConfig"]["PortBindings"]);self.assertEqual(set(item["NetworkSettings"]["Networks"]),{net1,net2})
                print("ACTUAL_PRESERVED_CHROMIUM_SANDBOX_PRIVATE_SPKI_UNAUTHENTICATED_HEALTH_STABLE",flush=True)
        finally:
            host.cleanup_steps([(name,lambda kind=kind,name=name:host.remove_labeled(cmd,kind,name,key,token)) for kind,name in reversed(reserved)])
        self.assertTrue(all(host.inspect_resource(kind,name) is None for kind,name in reserved))
        print("ACTUAL_PREAUTH_NETWORK_OWNED_RESOURCES_RETIRED_NO_AUTHORITY",flush=True)
if __name__=="__main__":unittest.main(verbosity=2)
