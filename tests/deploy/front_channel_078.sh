#!/usr/bin/env bash
# Sterile hosted acceptance only. No production, real issuer, external provider,
# owner browser/credentials, or persistent container. Fail if target port is busy.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
[[ -n "${GITHUB_RUN_ID:-}" ]]
root=$(mktemp -d); net="smarton-front078-${GITHUB_RUN_ID}"; names=("front078-customer-${GITHUB_RUN_ID}" "front078-issuer-${GITHUB_RUN_ID}")
relay_pid=""
cleanup(){
  if [[ -n "$relay_pid" ]]; then sudo -n kill -- "$relay_pid" 2>/dev/null || true; wait "$relay_pid" 2>/dev/null || true; fi
  docker rm -f "${names[@]}" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$root"
}
trap cleanup EXIT
for port in 443 8444; do
 if ss -H -ltn "sport = :$port" | grep -q .; then echo "fixed port already occupied; HOLD" >&2; exit 2; fi
done
# A collision on either fixed port must leave the other port closed.
for occupied in 443 8444; do
 sudo -n timeout --signal=TERM --kill-after=2s 8s python3 -I - "$occupied" <<'PYPORT' &
import socket,sys,time
p=int(sys.argv[1]); assert p in (443,8444)
with socket.socket() as s:
    s.bind(("127.0.0.1",p));s.listen(1);time.sleep(6)
PYPORT
 blocker=$!
 for _ in {1..15}; do if ss -H -ltn "sport = :$occupied" | grep -q .; then break; fi; sleep .1; done
 ss -H -ltn "sport = :$occupied" | grep -q .
 if sudo -n timeout 2s python3 -I deploy/smarton/local-loopback-078.py >"$root/hold.log" 2>&1; then echo "occupied port unexpectedly accepted";exit 2;fi
 grep -q 'fixed private TLS relays HOLD' "$root/hold.log"
 if [[ "$occupied" == 443 ]]; then other=8444;else other=443;fi
 if ss -H -ltn "sport = :$other" | grep -q .;then echo "partial listener leaked";exit 2;fi
 ss -H -ltn "sport = :$occupied" | grep -q .
 wait "$blocker" || true
done
cat > "$root/serve.py" <<'PY'
import http.server, ssl, sys, os
name, port=sys.argv[1],int(sys.argv[2])
assert os.getuid()==65534 and name in ("smarton.localhost","smarton-owner-idp.localhost")
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("Host") != (name if name=="smarton.localhost" else name+":8444"):
            self.send_error(421); return
        payload=("exact-fixture-"+name).encode()
        self.send_response(200);self.send_header("Content-Length",str(len(payload)));self.end_headers();self.wfile.write(payload)
    def log_message(self,*args): pass
s=http.server.ThreadingHTTPServer(("0.0.0.0",port),Handler)
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain("/fixture/cert.pem","/fixture/key.pem")
s.socket=ctx.wrap_socket(s.socket,server_side=True);s.serve_forever()
PY
chmod 755 "$root"; chmod 444 "$root/serve.py"
img='python@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e'
docker network create --internal --subnet 172.29.241.0/29 "$net" >/dev/null
[[ "$(docker network inspect --format '{{.Internal}}' "$net")" == true ]]
for idx in 0 1; do
 if [[ "$idx" == 0 ]]; then host=smarton.localhost; ip=172.29.241.2; port=8443; else host=smarton-owner-idp.localhost; ip=172.29.241.4; port=443; fi
 mkdir "$root/$host"; chmod 755 "$root/$host"
 openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$host" -addext "subjectAltName=DNS:$host" -keyout "$root/$host/key.pem" -out "$root/$host/cert.pem" >/dev/null 2>&1
 cp "$root/serve.py" "$root/$host/serve.py"; chmod 444 "$root/$host/"*
 docker run -d --name "${names[$idx]}" --network "$net" --ip "$ip" --read-only --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 --sysctl net.ipv4.ip_unprivileged_port_start=0 --mount "type=bind,source=$root/$host,target=/fixture,readonly" "$img" python -I /fixture/serve.py "$host" "$port" >/dev/null
done
# No production shell/env mode. Start only the reviewed fixed relay for a
# bounded CI lifetime, with internal network and fixture endpoints.
sudo -n timeout --signal=TERM --kill-after=5s 120s python3 -I deploy/smarton/local-loopback-078.py >"$root/relay.log" 2>&1 &
relay_pid=$!
for _ in {1..25}; do
 if grep -q 'fixed private TLS relays.*active' "$root/relay.log"; then break; fi
 kill -0 "$relay_pid"; sleep 1
done
grep -q 'fixed private TLS relays.*active' "$root/relay.log"
python3 - "$root" <<'PY'
import socket,ssl,sys,pathlib,time
root=pathlib.Path(sys.argv[1])
def req(name,trust,host):
    ctx=ssl.create_default_context(cafile=str(root/trust/"cert.pem"))
    with socket.create_connection(("127.0.0.1",443 if name!="smarton-owner-idp.localhost" else 8444),timeout=3) as raw:
        with ctx.wrap_socket(raw,server_hostname=name) as tls:
            tls.sendall(("GET / HTTP/1.0\r\nHost: "+host+"\r\n\r\n").encode())
            data=b""
            while True:
                p=tls.recv(8192)
                if not p:break
                data+=p
            return data
names=("smarton.localhost","smarton-owner-idp.localhost")
for name in names:
    for _ in range(12):
        try:
            out=req(name,name,name if name==names[0] else name+":8444");break
        except (ConnectionError,OSError):time.sleep(.25)
    else:raise AssertionError("fixed Docker TLS route not ready")
    assert b"200 OK" in out and ("exact-fixture-"+name).encode() in out
assert b"421" in req(names[0],names[0],names[1]+":8444")
assert b"421" in req(names[1],names[1],names[0])
for name,trust in [(names[1],names[0]),("wrong.invalid",names[0])]:
    try:req(name,trust,name)
    except (OSError,ssl.SSLError):pass
    else:raise AssertionError("wrong SNI/leaf unexpectedly accepted")
print("FIXED_DOCKER_PORTS_078_OK; realOwnerLogin=false; externalProviderCalls=0")
PY
# Both listeners are loopback only; no wildcard or LAN listener.
python3 - <<'PYLISTEN'
import subprocess
for port in (443,8444):
    lines=subprocess.check_output(["ss","-H","-ltn",f"sport = :{port}"],text=True).splitlines()
    assert len(lines)==1 and lines[0].split()[3]==f"127.0.0.1:{port}",lines
PYLISTEN
# Independent actual Chromium via CDP, exact per-leaf test-only SPKI pins.
pins=()
for host in smarton.localhost smarton-owner-idp.localhost; do
  pins+=("$(openssl x509 -in "$root/$host/cert.pem" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64 -A)")
done
mkdir -m 700 "$root/chrome-profile"
chrome="$(command -v google-chrome)"; test -x "$chrome"
node tests/unit/private_ports_browser_078.mjs "$chrome" "$root/chrome-profile" 443 8444 "${pins[0]},${pins[1]}"

