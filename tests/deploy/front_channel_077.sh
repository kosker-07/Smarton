#!/usr/bin/env bash
# Sterile hosted acceptance only. No production, real issuer, external provider,
# owner browser/credentials, or persistent container. Fail if target port is busy.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
[[ -n "${GITHUB_RUN_ID:-}" ]]
root=$(mktemp -d); net="smarton-front077-${GITHUB_RUN_ID}"; names=("front077-customer-${GITHUB_RUN_ID}" "front077-issuer-${GITHUB_RUN_ID}")
relay_pid=""
cleanup(){
  if [[ -n "$relay_pid" ]]; then sudo -n kill -- "$relay_pid" 2>/dev/null || true; wait "$relay_pid" 2>/dev/null || true; fi
  docker rm -f "${names[@]}" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$root"
}
trap cleanup EXIT
if ss -H -ltn 'sport = :443' | grep -q .; then echo "fixed port already occupied; HOLD" >&2; exit 2; fi
cat > "$root/serve.py" <<'PY'
import http.server, ssl, sys, os
name, port=sys.argv[1],int(sys.argv[2])
assert os.getuid()==65534 and name in ("smarton.localhost","smarton-owner-idp.localhost")
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("Host")!=name:
            self.send_error(421); return
        payload=("controlled-fixed-"+name).encode()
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
sudo -n timeout --signal=TERM --kill-after=5s 60s python3 -I deploy/smarton/local-loopback-077.py >"$root/relay.log" 2>&1 &
relay_pid=$!
for _ in {1..25}; do
 if grep -q 'fixed private SNI relay.*active' "$root/relay.log"; then break; fi
 kill -0 "$relay_pid"; sleep 1
done
grep -q 'fixed private SNI relay.*active' "$root/relay.log"
python3 - "$root" <<'PY'
import socket,ssl,sys,pathlib,time
root=pathlib.Path(sys.argv[1])
def req(name,trust,host):
    ctx=ssl.create_default_context(cafile=str(root/trust/"cert.pem"))
    with socket.create_connection(("127.0.0.1",443),timeout=3) as raw:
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
            out=req(name,name,name);break
        except (ConnectionError,OSError):time.sleep(.25)
    else:raise AssertionError("fixed Docker TLS route not ready")
    assert b"200 OK" in out and ("controlled-fixed-"+name).encode() in out
assert b"421" in req(names[0],names[0],names[1])
for name,trust in [(names[1],names[0]),("wrong.invalid",names[0])]:
    try:req(name,trust,name)
    except (OSError,ssl.SSLError):pass
    else:raise AssertionError("wrong SNI/leaf unexpectedly accepted")
print("FIXED_DOCKER_SNI_077_OK; realOwnerLogin=false; externalProviderCalls=0")
PY
