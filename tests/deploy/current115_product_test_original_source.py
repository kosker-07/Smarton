"""Exact read-only original source identity witness for isolated continued test.

The existing typed inventory helper accepts Docker NAMES, not IDs. Protected
scratch binds the original's immutable 64-hex container ID. Use Docker's
typed exact container inspect directly, without expanding general name APIs
or accepting a name, prefix, label search, fallback resource or mutation.
"""
import json,re,subprocess
from tests.deploy.current115_product_test_business_scratch import SCRATCH_FIELDS
ORIGINAL_PG="postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
def need(ok):
    if ok is not True:raise ValueError("exact original source identity HOLD")
def verify_original_source_by_id(scratch):
    """Internal protected scratch proof only. No raw Docker result returned.
    Caller continues to validate actual archive digest/root0400 mode/time and
    current scope; this verifies only original stopped container provenance.
    """
    need(type(scratch) is dict and set(scratch)==SCRATCH_FIELDS)
    cid,image,volume,target=(scratch[k] for k in ("source_container_id","source_image_id","source_volume","target_volume"))
    need(type(cid) is str and re.fullmatch(r"[a-f0-9]{64}",cid) is not None)
    need(type(image) is str and re.fullmatch(r"sha256:[a-f0-9]{64}",image) is not None)
    need(all(type(v) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",v) is not None for v in (volume,target)) and volume!=target)
    result=subprocess.run(["docker","container","inspect",cid],capture_output=True,timeout=10)
    need(result.returncode==0 and not result.stderr and 0<len(result.stdout)<=262144)
    rows=json.loads(result.stdout);need(type(rows) is list and len(rows)==1 and type(rows[0]) is dict)
    original=rows[0];need(original.get("Id")==cid and original.get("Image")==image and original["State"]["Running"] is False)
    config=original["Config"];labels=config.get("Labels")
    need(config.get("Image")==ORIGINAL_PG and type(labels) is dict and labels.get("com.docker.compose.service")=="prospective-business-db")
    project=labels.get("com.docker.compose.project");need(type(project) is str and project.startswith("smarton-prospective115-"))
    mounts=[m for m in original["Mounts"] if m.get("Destination")=="/var/lib/postgresql/data"]
    need(len(mounts)==1 and mounts[0].get("Type")=="volume" and mounts[0].get("Name")==volume)
    return True
