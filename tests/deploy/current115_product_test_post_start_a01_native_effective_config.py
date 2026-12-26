"""Pure effective-container metadata comparison for the dormant native fixture.

Expected inputs must be independently derived from actual pinned/owned images
and the exact reviewed creation recipe. This helper is no host observation or
identity/authority. An unsupported Docker shape is HOLD, not a relaxed match.
"""
from dataclasses import dataclass
import re
from internal.runtime.current115_product_test_native_identity import need

DB_COMMAND=("-c","ssl=on","-c","ssl_cert_file=/run/product-test-idp-db/server.pem","-c","ssl_key_file=/run/product-test-idp-db/server.key",
    "-c","hba_file=/run/product-test-idp-db/pg_hba.conf","-c","ident_file=/run/product-test-idp-db/pg_ident.conf",
    "-c","password_encryption=scram-sha-256","-c","log_statement=none","-c","log_min_error_statement=panic","-c","log_parameter_max_length=0","-c","log_parameter_max_length_on_error=0")
ISSUER_ENTRY=("/opt/keycloak/smarton-product-test-idp/entry.sh",)
REVIEWER_ENTRY=("/usr/local/bin/python3","-I","/deployment/phase2-reviewer-entry.py")

def string_sequence(v,*,allow_empty=False):
    if v is None and allow_empty:return ()
    need(type(v) is list and (allow_empty or bool(v)) and all(type(x) is str and x and "\0" not in x for x in v))
    return tuple(v)

def env_map(values):
    need(type(values) is list)
    result={}
    for item in values:
        need(type(item) is str and "\0" not in item)
        key,sep,value=item.partition("=")
        need(sep=="=" and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*",key) is not None and key not in result)
        result[key]=value
    return result

def db_environment(local_admin):
    need(type(local_admin) is str and local_admin=="smarton_product_test_ci_admin")
    return {"POSTGRES_USER":local_admin,"POSTGRES_DB":"postgres","PGDATA":"/var/lib/postgresql/data/pgdata",
        "POSTGRES_PASSWORD_FILE":"/run/product-test-idp-db/admin-password"}

def issuer_environment(approval_sha,projection_sha):
    need(all(type(x) is str and re.fullmatch(r"[a-f0-9]{64}",x) for x in (approval_sha,projection_sha)))
    return {"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton","SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY":"yes",
        "SMARTON_CURRENT115_PRODUCT_TEST_IDP_ENABLE":"1","SMARTON_PRODUCT_TEST_ROOT_APPROVAL_SHA256":approval_sha,
        "SMARTON_PRODUCT_TEST_PROJECTION_SHA256":projection_sha}

def reviewer_environment():
    return {"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton","SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY":"yes",
        "SMARTON_CURRENT115_PRODUCT_TEST_REVIEWER_NATIVE_ENABLE":"1"}

def _no_direct_credentials(env):
    # The only password-related explicit runtime environment is this
    # already-reviewed DB file reference. No raw credential variables.
    for k,v in env.items():
        if re.search(r"PASSWORD|CREDENTIAL|SECRET|API_KEY|TOKEN|DATABASE_URL|DB_DSN",k,re.I):
            need(k=="POSTGRES_PASSWORD_FILE" and v=="/run/product-test-idp-db/admin-password")

def _expected_mounts(host,actual,expected):
    """Canonical projected and actual mount shapes; volume uses exact Name."""
    need(type(expected) is tuple and len(expected)==len(set(expected)))
    have=host.get("Mounts");need(type(have) is list and len(have)==len(expected))
    def projected(m):
        need(type(m) is dict and set(m)<={"Type","Source","Target","ReadOnly","BindOptions","VolumeOptions"}
            and m["Type"] in ("bind","volume") and type(m.get("ReadOnly",False)) is bool)
        # No custom mount flags. Docker may materialize the reviewed defaults.
        need(m.get("BindOptions") in (None,{},{"Propagation":"rprivate"}) and m.get("VolumeOptions") in (None,{},{"NoCopy":False}))
        return m["Type"],m["Source"],m["Target"],not m.get("ReadOnly",False)
    need(type(actual) is list and len(actual)==len(expected))
    def observed(m):
        need(type(m) is dict and m["Type"] in ("bind","volume") and type(m["RW"]) is bool)
        src=m["Name"] if m["Type"]=="volume" else m["Source"]
        need(m.get("Propagation","") in ("","rprivate"))
        return m["Type"],src,m["Destination"],m["RW"]
    need(set(projected(m) for m in have)==set(expected) and set(observed(m) for m in actual)==set(expected))

def validate_effective_config(item,image,*,kind,image_id,image_ref,network,environment,mounts,reviewer_pins=()):
    """Pure exact effective-config comparison; no actual read or authority.

    The actual observer independently obtains the pinned image and expected
    resource values from protected policy. Do not derive expected values from
    the container being checked. No additional DB restrictions are enabled.
    """
    need(kind in ("db","issuer","reviewer") and type(item) is dict and type(image) is dict
        and type(image_id) is str and re.fullmatch(r"sha256:[a-f0-9]{64}",image_id) is not None and image["Id"]==image_id
        and item["Image"]==image_id and type(image_ref) is str and type(network) is str and bool(network))
    base=image["Config"];cfg=item["Config"];host=item["HostConfig"]
    need(type(base) is dict and type(cfg) is dict and type(host) is dict and cfg["Image"]==image_ref)
    entry=string_sequence(base["Entrypoint"]);base_cmd=string_sequence(base.get("Cmd"),allow_empty=True)
    if kind=="db":
        need(not reviewer_pins);cmd=DB_COMMAND;user=base["User"];need(type(user) is str)
        need(set(environment)==set(db_environment("smarton_product_test_ci_admin")) and environment==db_environment("smarton_product_test_ci_admin"))
    elif kind=="issuer":
        need(not reviewer_pins and entry==ISSUER_ENTRY and not base_cmd and base["User"]=="1000:0")
        cmd=();user="1000:0";need(environment==issuer_environment(environment["SMARTON_PRODUCT_TEST_ROOT_APPROVAL_SHA256"],environment["SMARTON_PRODUCT_TEST_PROJECTION_SHA256"]))
    else:
        need(type(reviewer_pins) is tuple and len(reviewer_pins)==2 and all(type(x) is str and re.fullmatch(r"[a-f0-9]{64}",x) for x in reviewer_pins)
            and entry==REVIEWER_ENTRY and not base_cmd and base["User"]=="65534:65534" and base["WorkingDir"]=="/app")
        cmd=reviewer_pins;user="65534:65534";need(environment==reviewer_environment())
    need(string_sequence(cfg["Entrypoint"])==entry and string_sequence(cfg.get("Cmd"),allow_empty=True)==cmd and
        item["Path"]==entry[0] and string_sequence(item.get("Args"),allow_empty=True)==entry[1:]+cmd and
        cfg["User"]==user and type(base["WorkingDir"]) is str and cfg["WorkingDir"]==base["WorkingDir"])
    expected=env_map(base["Env"]);expected.update(environment);_no_direct_credentials(expected);need(env_map(cfg["Env"])==expected)
    need(host["NetworkMode"]==network and host["Privileged"] is False and host["PublishAllPorts"] is False and not host.get("PortBindings")
        and all(v in (None,[]) for v in (item["NetworkSettings"].get("Ports") or {}).values()))
    need(host.get("AutoRemove") is False and (host.get("RestartPolicy") or {}).get("Name") in ("","no")
        and not (host.get("RestartPolicy") or {}).get("MaximumRetryCount"))
    need(host.get("PidMode","")=="" and host.get("UTSMode","")=="" and host.get("UsernsMode","")=="" and
        host.get("IpcMode","") in ("","private") and host.get("Runtime","") in ("","runc"))
    need(all(not host.get(x) for x in ("CapAdd","Devices","DeviceRequests","DeviceCgroupRules","VolumesFrom","Binds","Links","ExtraHosts","GroupAdd","Dns","DnsOptions","DnsSearch")))
    if kind=="db":
        need(not host.get("CapDrop") and not host.get("SecurityOpt") and not host.get("Sysctls") and host["ReadonlyRootfs"] is False and not host.get("Tmpfs"))
    else:
        need(host["CapDrop"]==["ALL"] and host["SecurityOpt"]==["no-new-privileges:true"] and
            host["Sysctls"]=={"net.ipv4.ip_unprivileged_port_start":"0"} and host["ReadonlyRootfs"] is (kind=="reviewer"))
        need((host.get("Tmpfs") or {})==({"/tmp":"mode=1777"} if kind=="reviewer" else {}))
    _expected_mounts(host,item["Mounts"],mounts)

def validate_endpoint(item,*,name,network_id,ip,running):
    """Compare exact projected endpoint for created app, actual endpoint for live.

    Created containers may have an empty NetworkID/EndpointID/IPAddress;
    actual network identity must independently be re-observed by caller.
    An empty endpoint is never claimed as a live attachment.
    """
    need(type(running) is bool and type(network_id) is str and re.fullmatch(r"[a-f0-9]{64}",network_id) is not None)
    state=item["State"];nets=item["NetworkSettings"]["Networks"];need(type(nets) is dict and name in nets)
    ep=nets[name];projection=ep["IPAMConfig"];need(type(projection) is dict and projection["IPv4Address"]==ip and
        set(projection)<={"IPv4Address","IPv6Address","LinkLocalIPs"} and not projection.get("IPv6Address") and not projection.get("LinkLocalIPs"))
    if running:
        need(state["Running"] is True and state["Status"]=="running" and ep["NetworkID"]==network_id and ep["IPAddress"]==ip and
            type(ep["EndpointID"]) is str and re.fullmatch(r"[a-f0-9]{64}",ep["EndpointID"]) is not None)
    else:
        need(state["Running"] is False and state["Status"]=="created" and ep["NetworkID"] in ("",network_id)
            and ep["IPAddress"]=="" and ep["EndpointID"]=="")
    need(not ep.get("GlobalIPv6Address"))
