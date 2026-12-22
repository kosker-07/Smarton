"""Offline SMARTon decision preview. No external connections or third-party packages."""
import argparse
import base64
import errno
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import sys
import threading
from zipfile import ZIP_DEFLATED, ZipFile

from engine import CASES, preview, continue_preliminary


HERE = Path(__file__).resolve().parent
VERSIONS = json.loads((HERE/"sources.json").read_text(encoding="utf-8"))
SHELL = HERE/"internal/shell"
LIMIT = threading.BoundedSemaphore(2)


def read(path):
    return path.read_text(encoding="utf-8")


def csp_hash(text):
    return "'sha256-" + base64.b64encode(sha256(text.encode()).digest()).decode() + "'"


def dashboard(results):
    source = read(SHELL/"index.html")
    css = read(SHELL/"shell.css") + "\n" + read(HERE/"panel.css")
    js = read(HERE/"panel.js")
    state = json.dumps(dict(cases=CASES, versions=VERSIONS,results=results),
                       ensure_ascii=True).replace("<", r"\u003c")
    policy = ("default-src 'none'; base-uri 'none'; form-action 'none'; "
              f"style-src {csp_hash(css)}; script-src {csp_hash(js)}; "
              + ("connect-src 'none'" if results else "connect-src 'self'"))
    source = re.sub(r'<meta http-equiv="Content-Security-Policy"[^>]+>',
                    f'<meta http-equiv="Content-Security-Policy" content="{policy}">', source)
    source = source.replace('<link rel="stylesheet" href="shell.css">',f"<style>{css}</style>")
    source = source.replace("Simulated agency overview", "Campaign review")
    source = source.replace("Simulation · Offline", "Simulation only")
    source = source.replace('href="#activity">Activity','href="#activity">Review')
    source = source.replace('href="#report">Report','href="#report">Budget')
    head, main = source.split('<main id="overview" tabindex="-1">')
    tail = main.split("</main>")[1]
    content = head + '<main id="overview" tabindex="-1">' + read(HERE/"panel.html") + "</main>" + tail
    return content.replace("</body>", '<script id="pilot-data" type="application/json">'
                           + state + "</script><script>" + js + "</script></body>").encode()


def write(path, content):
    temp = path.with_name(path.name+".part")
    temp.write_bytes(content)
    temp.replace(path)


def build():
    results = {key:preview(key) for key in CASES}
    html = dashboard(results)
    dest = HERE/"SMARTon.html"
    files = [HERE/name for name in ("app.py","engine.py","reviewer.py",
                                    "sources.json","panel.html","panel.css","panel.js","PILOT.md")]
    files.extend(HERE/"internal"/path for _,paths in VERSIONS.values() for path in paths)
    artifacts = {str(p.relative_to(HERE)):p.read_bytes() for p in files}
    artifacts["SMARTon.html"] = html
    artifacts["decisions.json"] = (json.dumps(results,indent=2)+"\n").encode()
    manifest = {name:sha256(data).hexdigest() for name,data in artifacts.items()}
    artifacts["manifest.json"] = (json.dumps(manifest,indent=2,sort_keys=True)+"\n").encode()
    package = HERE/"SMARTon-pilot.zip"
    temp = HERE/"SMARTon-pilot.zip.part"
    with ZipFile(temp,"w",compression=ZIP_DEFLATED) as z:
        for name, data in artifacts.items():
            z.writestr("SMARTon-pilot/"+name,data)
    for name in ("decisions.json","manifest.json","SMARTon.html"):
        write(HERE/name,artifacts[name])
    temp.replace(package)
    print(dest, package, sep="\n")
    for key, result in results.items():
        print(key, result["status"], result["decisions"])


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        port = self.server.server_port
        if self.headers.get("Host") not in (f"127.0.0.1:{port}",f"localhost:{port}"):
            self.send_error(403)
            return
        path = self.path
        if path in ("/", "/index.html"):
            data, mime = self.server.page,"text/html"
        elif path.startswith("/api/preview/") and path.removeprefix("/api/preview/") in CASES:
            if not LIMIT.acquire(blocking=False):
                self.send_error(503)
                return
            try:
                data = json.dumps(preview(path.removeprefix("/api/preview/"))).encode()
                mime = "application/json"
            except Exception:
                self.send_error(500,"Preview unavailable")
                return
            finally:
                LIMIT.release()
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type",mime+"; charset=utf-8")
        self.send_header("Content-Length",str(len(data)))
        self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("X-Frame-Options","DENY")
        self.send_header("Cross-Origin-Resource-Policy","same-origin")
        self.send_header("Referrer-Policy","no-referrer")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self,*args):
        pass


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--build",action="store_true")
    parser.add_argument("--continue",action="store_true",dest="resume",
                        help="Evaluate the synthetic no-kickoff case in separate GM/A15 processes")
    parser.add_argument("--port",type=int,default=None)
    args=parser.parse_args()
    if args.resume:
        print(json.dumps(continue_preliminary(), sort_keys=True))
    elif args.build:
        build()
    else:
        try:
            listener = ThreadingHTTPServer(("127.0.0.1",18765 if args.port is None else args.port), Handler)
        except OSError as exc:
            if args.port is not None or exc.errno != errno.EADDRINUSE:
                raise
            listener = ThreadingHTTPServer(("127.0.0.1",0), Handler)
        with listener as server:
            server.page=dashboard({})
            print(f"SMARTon · http://127.0.0.1:{server.server_port}/",flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                sys.exit(0)
