"""Independent fixed synthetic identity-precursor scratch operator process.
No business consent, request, role or approval. Independently inspect actual
fresh identity-only cluster and protected realm/cert inputs before deriving
scope; independently fetch actual local issuer keys before app start.
"""
from pathlib import Path
from urllib.parse import urlsplit
import argparse,base64,json,os,re,time
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from internal.runtime.current115_product_test_profile import PURPOSE,PROFILE,ISSUER,AUDIENCE,CUSTOMER_ORIGIN,REVIEW_ORIGIN,ROLE_FIELDS
from internal.runtime.current115_product_test_native_identity import PRECURSOR_PURPOSE,CUSTOMER_AUDIENCE,CUSTOMER_CALLBACK,REALM,IDENTITY_DB_NAME,IDENTITY_DB_ROLE,IDENTITY_DB_ADMIN,parse_approval,need,canonical,digest
from current115_product_test_native_scratch import root_guard,protected_read,owned,exact_network,no_ports,check_cert,cmd,write,PG
FIELDS=frozenset(("purpose","token","work","db_name","db_id","db_network","db_network_id","ui_network","ui_network_id","volume","volume_id","issuer_image","issuer_image_id","app_image","app_image_id","db_cidr","ui_cidr","db_ip","issuer_db_ip","issuer_ui_ip","app_ui_ip","actors","tenant","customer_external_sub","reviewer_external_sub","expires_at"))
def read_policy(path,sha):
    raw=protected_read(path,16384);need(digest(raw)==sha)
    def pairs(items):
        out={}
        for k,v in items:need(k not in out);out[k]=v
        return out
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs);need(type(v) is dict and set(v)==FIELDS and raw==canonical(v))
    need(v["purpose"]=="SMARTON_CURRENT115_PRODUCT_NATIVE_PRECURSOR_OPERATOR_POLICY_V1" and type(v["token"]) is str and re.fullmatch(r"[a-f0-9]{12}",v["token"]) is not None)
    prefix="smarton-product-native-"+v["token"]
    need((v["db_name"],v["db_network"],v["ui_network"],v["volume"],v["issuer_image"],v["app_image"])==(prefix+"-db",prefix+"-dbnet",prefix+"-uinet",prefix+"-identity",prefix+"-issuer:review",prefix+"-app:review"))
    need(owned("image",v["issuer_image"],v["token"])["Id"]==v["issuer_image_id"] and owned("image",v["app_image"],v["token"])["Id"]==v["app_image_id"])
    root=Path(v["work"]);need(root.is_absolute() and root.resolve()==root and root.name==prefix and path==root/"operator-policy.json")
    rs=root.lstat();need(rs.st_uid==0 and rs.st_gid==0 and (rs.st_mode&0o777)==0o700)
    need(type(v["expires_at"]) is int and int(time.time())<v["expires_at"]<=int(time.time())+600)
    return v,root
def db_observation(v):
    db=owned("container",v["db_name"],v["token"]);need(db["Id"]==v["db_id"] and db["Config"]["Image"]==PG and db["State"]["Running"] is True);no_ports(db)
    need(set(db["NetworkSettings"]["Networks"])=={v["db_network"]})
    vol=owned("volume",v["volume"],v["token"]);need(vol["Name"]==v["volume_id"] and vol["Driver"]=="local")
    mounts=db["Mounts"];need(len(mounts)==3 and {m["Destination"] for m in mounts}=={"/var/lib/postgresql/data","/run/product-test-idp-db","/docker-entrypoint-initdb.d/00-product-test.sql"})
    need(any(m["Type"]=="volume" and m["Name"]==v["volume"] and m["Destination"]=="/var/lib/postgresql/data" for m in mounts) and all(not m["RW"] for m in mounts if m["Type"]=="bind"))
    base=("docker","exec","-u","postgres",v["db_name"],"psql","-XAtw","-d",IDENTITY_DB_NAME,"-U",IDENTITY_DB_ADMIN,"-c")
    cluster=cmd(*base,"SELECT system_identifier FROM pg_control_system()").decode().strip();need(re.fullmatch(r"[0-9]{19,20}",cluster) is not None)
    dbs=cmd(*base,"SELECT datname FROM pg_database ORDER BY datname").decode().splitlines();need(set(dbs)=={"postgres","template0","template1",IDENTITY_DB_NAME})
    role=cmd(*base,"SELECT (rolcanlogin AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls)::text FROM pg_roles WHERE rolname='"+IDENTITY_DB_ROLE+"'").decode().strip();need(role=="true")
    return cluster
def approve(path,sha):
    v,root=read_policy(path,sha)
    exact_network(v["db_network"],v["db_network_id"],v["token"],v["db_cidr"],{v["db_name"]:v["db_ip"]})
    exact_network(v["ui_network"],v["ui_network_id"],v["token"],v["ui_cidr"],{})
    cluster=db_observation(v);realm=protected_read(root/"realm.json");r=json.loads(realm)
    need(r["realm"]==REALM and r["enabled"] is True and len(r["users"])==2 and {x["id"] for x in r["users"]}=={v["customer_external_sub"],v["reviewer_external_sub"]})
    c={x["clientId"]:x for x in r["clients"]};need(set(c)=={CUSTOMER_AUDIENCE,AUDIENCE})
    for aud,cb in ((CUSTOMER_AUDIENCE,CUSTOMER_CALLBACK),(AUDIENCE,REVIEW_ORIGIN+"/review/oidc/callback")):
        q=c[aud];need(q["enabled"] is True and q["publicClient"] is False and q["directAccessGrantsEnabled"] is False and q["redirectUris"]==[cb])
    pki=root/"pki"
    dbca=protected_read(pki/"db"/"ca.pem");dbcert=protected_read(pki/"db"/"server.pem")
    ica=protected_read(pki/"issuer"/"ca.pem");icert=protected_read(pki/"issuer"/"server.pem")
    uca=protected_read(pki/"ui"/"ca.pem");ucert=protected_read(pki/"ui"/"server.pem")
    check_cert(dbca,dbcert,["product-test-idp-db.smarton.invalid"]);check_cert(ica,icert,[urlsplit(ISSUER).hostname]);check_cert(uca,ucert,[urlsplit(CUSTOMER_ORIGIN).hostname,urlsplit(REVIEW_ORIGIN).hostname])
    rec={k:v[k] for k in ("actors","tenant","customer_external_sub","reviewer_external_sub","db_cidr","ui_cidr","db_ip","issuer_db_ip","issuer_ui_ip","app_ui_ip","expires_at")}
    rec.update(purpose=PRECURSOR_PURPOSE,parent_purpose=PURPOSE,profile=PROFILE,issuer=ISSUER,customer_origin=CUSTOMER_ORIGIN,review_origin=REVIEW_ORIGIN,customer_audience=CUSTOMER_AUDIENCE,reviewer_audience=AUDIENCE,test_only=True,product_authority=False,identity_db_cluster=cluster,realm_sha=digest(realm),db_ca_sha=digest(dbca),issuer_ca_sha=digest(ica),issuer_cert_sha=digest(icert),ui_ca_sha=digest(uca),ui_cert_sha=digest(ucert))
    raw=canonical(rec);approval=parse_approval(raw,expected_sha=digest(raw),now=int(time.time()));write(root/"approved-precursor.json",raw)
    return approval.digest
def issuer_doc(v,root,path):
    need(path in ("/.well-known/openid-configuration","/protocol/openid-connect/certs"))
    host=urlsplit(ISSUER).hostname
    pin=check_cert(protected_read(root/"pki/issuer/ca.pem"),protected_read(root/"pki/issuer/server.pem"),[host])
    q=cmd("curl","--noproxy","*","-fsS","--max-time","5","--cacert",str(root/"pki/issuer/ca.pem"),"--pinnedpubkey","sha256//"+pin,"--resolve",host+":443:"+v["issuer_ui_ip"],ISSUER+path,timeout=7)
    need(0<len(q)<=65536)
    def pairs(items):
        o={}
        for k,x in items:need(k not in o);o[k]=x
        return o
    return json.loads(q.decode("utf-8"),object_pairs_hook=pairs)
def key_policy(path,sha,approval_sha):
    v,root=read_policy(path,sha);raw=protected_read(root/"approved-precursor.json",16384);approval=parse_approval(raw,expected_sha=approval_sha,now=int(time.time()));a=approval.record()
    need(db_observation(v)==a["identity_db_cluster"])
    issuer_name="smarton-product-native-"+v["token"]+"-issuer";issuer=owned("container",issuer_name,v["token"]);no_ports(issuer);need(issuer["State"]["Running"] is True and issuer["Image"]==v["issuer_image_id"] and set(issuer["NetworkSettings"]["Networks"])=={v["db_network"],v["ui_network"]})
    mounts=issuer["Mounts"];need(len(mounts)==2 and all(not x["RW"] and x["Type"]=="bind" for x in mounts) and {x["Destination"]:x["Source"] for x in mounts}=={"/run/smarton-product-test-idp":str(root/"issuer"),"/opt/keycloak/data/import/smarton-product-review-test-realm.json":str(root/"active-realm.json")})
    exact_network(v["db_network"],v["db_network_id"],v["token"],v["db_cidr"],{v["db_name"]:v["db_ip"],issuer_name:v["issuer_db_ip"]})
    exact_network(v["ui_network"],v["ui_network_id"],v["token"],v["ui_cidr"],{issuer_name:v["issuer_ui_ip"]})
    ca=protected_read(root/"pki/issuer/ca.pem");cert=protected_read(root/"pki/issuer/server.pem");need(digest(ca)==a["issuer_ca_sha"] and digest(cert)==a["issuer_cert_sha"])
    # Independently pin both CA and actual TLS leaf before the actual fixed JWKS read.
    import socket,ssl
    from cryptography import x509
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.load_verify_locations(cadata=ca.decode("ascii"))
    with socket.create_connection((v["issuer_ui_ip"],443),timeout=5) as sock:
        with ctx.wrap_socket(sock,server_hostname=urlsplit(ISSUER).hostname) as tls:need(digest(tls.getpeercert(binary_form=True))==digest(x509.load_pem_x509_certificate(cert).public_bytes(Encoding.DER)))
    d=issuer_doc(v,root,"/.well-known/openid-configuration");need((d["issuer"],d["authorization_endpoint"],d["token_endpoint"],d["jwks_uri"])==(ISSUER,ISSUER+"/protocol/openid-connect/auth",ISSUER+"/protocol/openid-connect/token",ISSUER+"/protocol/openid-connect/certs"))
    j=issuer_doc(v,root,"/protocol/openid-connect/certs");need(type(j) is dict and type(j.get("keys")) is list)
    keys={}
    for item in j["keys"]:
        if item.get("kty")!="RSA" or item.get("alg")!="RS256" or item.get("use")!="sig":continue
        kid=item["kid"];need(type(kid) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",kid) is not None and kid not in keys)
        def number(x):
            need(type(x) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,1024}",x) is not None)
            return int.from_bytes(base64.urlsafe_b64decode(x+"="*((-len(x))%4)),"big")
        key=rsa.RSAPublicNumbers(number(item["e"]),number(item["n"])).public_key();need(key.key_size>=2048)
        keys[kid]=key.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
    need(1<=len(keys)<=4)
    record={"purpose":"SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_KEY_POLICY_V1","approval_sha":approval_sha,"issuer":ISSUER,"audiences":[CUSTOMER_AUDIENCE,AUDIENCE],"subjects":[a["customer_external_sub"],a["reviewer_external_sub"]],"public":{k:digest(x) for k,x in keys.items()}}
    write(root/"approved-public-keys.json",canonical({k:base64.b64encode(x).decode("ascii") for k,x in keys.items()}))
    return digest(canonical(record))
if __name__=="__main__":
    try:
        root_guard();p=argparse.ArgumentParser();p.add_argument("mode",choices=("approve","keys"));p.add_argument("--policy",type=Path,required=True);p.add_argument("--sha",required=True);p.add_argument("--approval-sha");x=p.parse_args()
        result=approve(x.policy,x.sha) if x.mode=="approve" else key_policy(x.policy,x.sha,x.approval_sha)
        print(result,flush=True)
    except Exception:raise SystemExit(78)
