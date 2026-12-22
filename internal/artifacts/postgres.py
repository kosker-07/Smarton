"""Trusted server metadata receipt boundary; no raw artifact, provider or model I/O."""
from contextlib import closing
from dataclasses import dataclass
import re

_ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}",re.ASCII)
_KEY=re.compile(r"[A-Za-z0-9_-]{1,64}",re.ASCII)
_SHA=re.compile(r"[a-f0-9]{64}",re.ASCII)
_ROLES=frozenset(["GM","EVIDENCE"]+[f"A{i:02d}" for i in range(1,16)])
_RESULT=frozenset(("registered","replay","conflict","denied"))
_RECORD="SELECT snapshot_v1.record_artifact_receipt("+",".join(["%s"]*16)+")"
_READ="SELECT * FROM snapshot_v1.read_artifact_receipt("+",".join(["%s"]*8)+")"

def _label(v):return type(v) is str and 0<len(v)<=256 and v.strip() and "\x00" not in v
def _id(v):return type(v) is str and _ID.fullmatch(v) is not None
def _sha(v):return type(v) is str and _SHA.fullmatch(v) is not None

@dataclass(frozen=True,slots=True,repr=False)
class ArtifactActor:
    """Construct only from verified internal worker/reviewer authentication."""
    tenant:str
    actor_id:str
    role:str
    verified:bool

@dataclass(frozen=True,slots=True,repr=False)
class ArtifactJob:
    """Exact trusted canonical queue identity/fencing generation."""
    subject:str
    key:str
    generation:int

@dataclass(frozen=True,slots=True,repr=False)
class ArtifactReference:
    """Metadata alone; verified means authenticated DB lineage, not content quality."""
    id:str
    tenant:str
    kind:str
    digest:str
    provenance:str
    producer_role:str|None
    verified:bool
    target_sha256:str|None
    reviewer_id:str|None
    producer_id:str|None
    verdict:str|None

    def to_role_input(self):
        """Use only repository-issued references; v2 loader may still be absent."""
        from internal.skills.role_envelope import ArtifactInput
        return ArtifactInput(self.id,self.tenant,self.kind,self.digest,self.provenance,
            self.producer_role,self.verified,self.target_sha256,self.reviewer_id,self.producer_id,self.verdict)

def _valid(actor,job):
    return (type(actor) is ArtifactActor and _label(actor.tenant) and _id(actor.actor_id)
            and type(actor.role) is str and actor.role in _ROLES and actor.verified is True
            and type(job) is ArtifactJob and _id(job.subject) and type(job.key) is str
            and _KEY.fullmatch(job.key) is not None and type(job.generation) is int and 1<=job.generation<=2)

def _target(actor,target):
    return (type(target) is ArtifactReference and target.verified is True and type(target.tenant) is str
            and target.tenant==actor.tenant and type(target.provenance) is str and target.provenance in ("AGENT_ARTIFACT","IMMUTABLE_ARTIFACT")
            and _id(target.id) and _sha(target.digest) and _id(target.producer_id))

def _safe_reference(r,actor,id_value,projection):
    if (type(r) is not ArtifactReference or type(r.tenant) is not str or r.tenant!=actor.tenant
         or r.verified is not True or not _id(r.id) or r.id!=id_value or not _sha(r.digest)
         or not _id(r.kind) or type(r.provenance) is not str):
        return False
    if projection=="review_target" and r.provenance!="IMMUTABLE_ARTIFACT":return False
    if r.provenance in ("AGENT_ARTIFACT","IMMUTABLE_ARTIFACT"):
        return (type(r.producer_role) is str and r.producer_role in _ROLES-{"A15","EVIDENCE"}
                and _id(r.producer_id) and all(v is None for v in (r.target_sha256,r.reviewer_id,r.verdict))
                and (r.provenance!="IMMUTABLE_ARTIFACT" or (projection=="review_target" and r.kind=="immutable_artifact_version")))
    if r.provenance=="VERIFIED_TEST_EVIDENCE":
        return (r.kind=="exact_test_evidence" and _sha(r.target_sha256) and r.target_sha256!=r.digest
                and all(v is None for v in (r.producer_role,r.producer_id,r.reviewer_id,r.verdict)))
    if r.provenance=="INDEPENDENT_VERDICT":
        return (r.kind=="A15_exact_artifact_verdict" and r.producer_role=="A15" and _sha(r.target_sha256)
                and r.target_sha256!=r.digest and _id(r.producer_id) and _id(r.reviewer_id) and r.producer_id!=r.reviewer_id
                and type(r.verdict) is str and r.verdict in ("PASS","FAIL"))
    return False

class ArtifactAuthority:
    """Separate trusted factories. Model output cannot obtain these factories.

    No authenticated producer/evidence/reviewer claim is created from a model
    JSON body. The independent review service alone may call record_review after
    actual evidence review. No publication or role activation is authorized.
    """
    def __init__(self,writer,evidence,reviewer,reader,*,expected_database):
        if not all(map(callable,(writer,evidence,reviewer,reader))) or not _label(expected_database):
            raise ValueError("artifact configuration")
        self._factories={"artifact_writer":writer,"artifact_evidence_writer":evidence,
                         "artifact_reviewer":reviewer,"artifact_reader":reader}
        self._database=expected_database

    def _call(self,role,actor,sql,args,*,read=False):
        try:
            with closing(self._factories[role]()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!="IDLE":
                    raise ValueError("connection")
                with db.transaction():
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute("SET LOCAL statement_timeout='5s'")
                    identity=db.execute("""SELECT current_database(),current_user,session_user,
                    current_setting('transaction_isolation'),current_setting('transaction_read_only'),pg_my_temp_schema()=0,
                    nullif(current_setting('smarton.tenant',true),''),
                    nullif(current_setting('smarton.artifact_actor',true),''),
                    NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb
                     AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
                    NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
                    FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
                    if identity!=(self._database,role,role,"read committed","off",True,None,None,True,True):
                        raise ValueError("connection")
                    if db.execute("SELECT set_config('smarton.tenant',%s,true)",(actor.tenant,)).fetchone()!=(actor.tenant,):
                        raise ValueError("binding")
                    if db.execute("SELECT set_config('smarton.artifact_actor',%s,true)",(actor.actor_id,)).fetchone()!=(actor.actor_id,):
                        raise ValueError("binding")
                    rows=db.execute(sql,args).fetchall()
                    if read:
                        if not rows:return None
                        if len(rows)!=1 or len(rows[0])!=11:raise ValueError("result")
                        result=ArtifactReference(*rows[0])
                        if not _safe_reference(result,actor,args[-2],args[-1]):raise ValueError("result")
                    else:
                        if len(rows)!=1 or len(rows[0])!=1 or type(rows[0][0]) is not str or rows[0][0] not in _RESULT:
                            raise ValueError("result")
                        result=rows[0][0]
            return result
        except Exception:
            return None if read else "unavailable"

    def _record(self,actor,job,role,op,id_value,kind,digest,target=None,evidence=None,verdict=None):
        return self._call(role,actor,_RECORD,(actor.tenant,job.subject,job.key,job.generation,actor.actor_id,actor.role,
            id_value,kind,digest,op,target.id if target else None,target.digest if target else None,
            target.producer_id if target else None,evidence.id if evidence else None,evidence.digest if evidence else None,verdict))

    def record_draft(self,actor,job,id_value,kind,digest):
        if (not _valid(actor,job) or actor.role in ("A15","EVIDENCE") or not _id(id_value)
            or not _id(kind) or not _sha(digest)):return "denied"
        return self._record(actor,job,"artifact_writer","draft",id_value,kind,digest)

    def record_verified_test(self,actor,job,id_value,digest,target,*,verified_test):
        if (not _valid(actor,job) or actor.role!="EVIDENCE" or not _id(id_value) or not _sha(digest)
            or verified_test is not True or not _target(actor,target) or target.producer_id==actor.actor_id):return "denied"
        return self._record(actor,job,"artifact_evidence_writer","test",id_value,"exact_test_evidence",digest,target)

    def record_independent_review(self,actor,job,id_value,digest,target,evidence,verdict,*,independently_verified):
        if (not _valid(actor,job) or actor.role!="A15" or independently_verified is not True
            or not _id(id_value) or not _sha(digest) or not _target(actor,target) or target.producer_id==actor.actor_id
            or type(evidence) is not ArtifactReference or evidence.verified is not True or evidence.tenant!=actor.tenant
            or evidence.provenance!="VERIFIED_TEST_EVIDENCE" or evidence.kind!="exact_test_evidence"
            or evidence.target_sha256!=target.digest or not _id(evidence.id) or not _sha(evidence.digest)
            or type(verdict) is not str or verdict not in ("PASS","FAIL")):return "denied"
        return self._record(actor,job,"artifact_reviewer","review",id_value,"A15_exact_artifact_verdict",digest,target,evidence,verdict)

    def read(self,actor,job,id_value,*,review_target=False):
        if not _valid(actor,job) or not _id(id_value) or type(review_target) is not bool:return None
        return self._call("artifact_reader",actor,_READ,(actor.tenant,job.subject,job.key,job.generation,actor.actor_id,
                           actor.role,id_value,"review_target" if review_target else "input"),read=True)
