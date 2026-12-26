"""Disposable ordinary reviewer preparation only. No identity issuer
activation, reviewer decision, scope, customer, epoch, transport, or provider.
"""
import ast,copy,inspect,json,os,re,secrets,subprocess,tempfile,time,unittest
from ipaddress import IPv4Network
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import current115_native_reviewer_e2e_host as host
from current115_native_metadata_reviewer_activation import require_reviewed_activation,Hold as ActivationHold
from current115_native_reviewer_issuer_operator import guard as require_reviewed_operator,Hold as OperatorHold

def command(*args):
    return subprocess.run(args,check=True,capture_output=True,timeout=180).stdout
def row(i,name,driver,config,scope="local"):
    return {"Id":str(i)*64,"Name":name,"Driver":driver,"Scope":scope,"IPAM":{"Config":config}}
def rows():
    return [row(1,"host","host",None),row(2,"none","null",None),row(3,"bridge","bridge",[{"Subnet":"172.17.0.0/16"}])]
def fake(items,ids=None):
    if ids is None:ids=[r["Id"] for r in items]
    def cmd(*args):
        if args==("docker","network","ls","--no-trunc","-q"):return ("\n".join(ids)+"\n").encode()
        assert args==("docker","network","inspect",*ids)
        return json.dumps(items).encode()
    return SimpleNamespace(cmd=cmd)
def require_actual():
    assert os.geteuid()==0 and os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")=="kosker-07/Smarton"
    assert os.environ.get("SMARTON_REVIEWER_NETWORK_PREPARATION_ONLY")=="yes" and host.REVIEWED_E2E_PINS==()
class NetworkPreparation(unittest.TestCase):
    def test_builtin_null_only_and_overlap(self):
        sample=rows()+[row(4,"custom","bridge",[{"Subnet":"10.231.0.0/23"},{"Subnet":"2001:db8::/64"}])]
        self.assertEqual(host.private_subnets(fake(sample)),[IPv4Network("10.231.2.0/24"),IPv4Network("10.231.3.0/24")])
        sample[0]["IPAM"]["Config"]=[];sample[1]["IPAM"]["Config"]=[]
        self.assertEqual(host.private_subnets(fake(sample))[0],IPv4Network("10.231.2.0/24"))
    def test_custom_null_empty_malformed_or_ambiguous_rejected(self):
        values=[None,[],{},[{}],[{"Subnet":"not-a-network"}],[{"Subnet":"10.231.0.1/24"}],[{"Subnet":123}],[{"Subnet":"10.231.0.0"}]]
        for v in values:
            with self.subTest(v=v),self.assertRaises(host.Hold):host.private_subnets(fake(rows()+[row(4,"custom","bridge",v)]))
        for bad in [row(4,"custom","host",None),row(4,"custom","null",None),row(4,"host","bridge",None),row(4,"host","host",None,"global")]:
            with self.assertRaises(host.Hold):host.private_subnets(fake(rows()+[bad]))
        with self.assertRaises(host.Hold):host.private_subnets(fake(rows()[1:]))
        with self.assertRaises(host.Hold):host.private_subnets(fake(rows(),["1"*64,"2"*64,"4"*64]))
        with self.assertRaises(host.Hold):host.private_subnets(fake(rows(),["1"*64,"1"*64,"3"*64]))
    def test_no_available_private_subnets_fails_closed(self):
        with self.assertRaises(host.Hold):host.private_subnets(fake(rows()+[row(4,"custom","bridge",[{"Subnet":"10.231.0.0/16"}])]))
    def test_actual_network_and_db_preparation_not_issuer(self):
        require_actual()
        token=secrets.token_hex(10);prefix="smarton-reviewer-preflight-"+token
        p=SimpleNamespace(cmd=command)
        initial=host.private_subnets(p)
        # Real collision: reserve only first returned private subnet on an
        # internal owned network. Candidate allocator must avoid it.
        collision=prefix+"-collision";created=False
        self.assertIsNone(host.inspect_resource("network",collision))
        try:
            created=True
            command("docker","network","create","--internal","--subnet",str(initial[0]),"--label","smarton.scratch.reviewer-token="+token,collision)
            after=host.private_subnets(p)
            self.assertTrue(all(not n.overlaps(initial[0]) for n in after))
            self.assertNotEqual(after[0],after[1])
            with tempfile.TemporaryDirectory(prefix=prefix+"-",dir="/tmp") as work:
                # Exercise exactly ordinary resource preparation statements
                # from reviewed prepare(), stopping before issuer approval.
                tree=ast.parse(inspect.getsource(host.ReviewerEnvironment.prepare).lstrip())
                fn=tree.body[0];body=[];collect=False
                for n in fn.body:
                    if isinstance(n,ast.Assign) and any(isinstance(t,ast.Tuple) and [getattr(x,"id",None) for x in t.elts]==["dbnet","uinet"] for t in n.targets):collect=True
                    if collect:body.append(n)
                    if collect and isinstance(n,ast.Expr) and isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Name) and n.value.func.id=="wait":break
                assert body and isinstance(body[-1],ast.Expr)
                # No actual role, reviewer realm, parent approval, issuer,
                # scope or guarded prepare() invocation in this slice.
                source=ast.unparse(ast.Module(body=body,type_ignores=[]))
                assert "operator_process" not in source and "native_fd" not in source and "compile_synthetic_realm" not in source
                class PrepOnly:
                    make_network=host.ReviewerEnvironment.make_network
                    start=host.ReviewerEnvironment.start
                    inspect=host.ReviewerEnvironment.inspect
                e=PrepOnly();e.panel=p;e.work=Path(work);e.prefix=prefix;e.token=token;e.networks=[];e.containers=[]
                ns={**vars(host),"self":e,"p":p}
                try:
                    exec(compile(ast.fix_missing_locations(ast.Module(body=body,type_ignores=[])),"<ordinary-db-preparation-only>","exec"),ns)
                    self.assertEqual(len(e.networks),2);self.assertEqual(len(e.containers),1)
                    db=e.containers[0];info=host.inspect_resource("container",db)
                    self.assertEqual(info["Config"]["Labels"]["smarton.scratch.metadata-reviewer-identity"],"db")
                    self.assertFalse(info["HostConfig"]["PortBindings"]);self.assertEqual(len(info["NetworkSettings"]["Networks"]),1)
                    self.assertTrue(info["State"]["Running"])
                    for name in e.networks:
                        n=host.inspect_resource("network",name);self.assertTrue(n["Internal"])
                        self.assertEqual(n["Labels"]["smarton.scratch.reviewer-token"],token)
                    plan=ns["plan"]
                    witness=command("docker","exec","-u","postgres",db,"psql","-XAtw","-d",plan["db_name"],"-U",plan["local_admin"],"-c","SELECT current_database(), current_setting('server_version_num')::int/10000, current_setting('ssl'), (SELECT count(*) FROM pg_roles WHERE rolname='smarton_metadata_reviewer_idp'),(SELECT count(*) FROM pg_roles WHERE rolname='customer_strategy_metadata_review_service'), (SELECT count(*) FROM information_schema.tables WHERE table_schema='public')").decode().strip()
                    self.assertEqual(witness,plan["db_name"]+"|16|on|1|0|0")
                    print("ACTUAL_PRIVATE_DOCKER_OVERLAP_AND_EXACT_REVIEWER_DB_PREP_NO_ISSUER_OR_AUTHORITY",flush=True)
                except Exception:
                    # Bounded redacted ordinary startup diagnostics only.
                    for db in e.containers:
                        r=subprocess.run(["docker","logs",db],capture_output=True,timeout=10)
                        raw=(r.stdout+r.stderr).lower()
                        for label,needle in (("permission","permission denied"),("key_mode","private key file"),("sql_syntax","syntax error"),("missing_db","does not exist"),("authentication","authentication failed"),("hba","pg_hba.conf")):
                            if needle.encode() in raw:print("REVIEWER_DB_PREP_DIAGNOSTIC "+label,flush=True)
                    raise
                finally:
                    actions=[("container:"+n,lambda n=n:host.remove_labeled(command,"container",n,"smarton.scratch.reviewer-token",token)) for n in reversed(e.containers)]
                    actions += [("network:"+n,lambda n=n:host.remove_labeled(command,"network",n,"smarton.scratch.reviewer-token",token)) for n in reversed(e.networks)]
                    host.cleanup_steps(actions)
        finally:
            if created:host.remove_labeled(command,"network",collision,"smarton.scratch.reviewer-token",token)
        self.assertIsNone(host.inspect_resource("network",collision))
    def test_ordinary_issuer_approval_entry_gates_still_closed(self):
        require_actual()
        with self.assertRaises(ActivationHold):require_reviewed_activation()
        with self.assertRaises(OperatorHold):require_reviewed_operator()
        with self.assertRaises(host.Hold):host.require_reviewed_e2e()
if __name__=="__main__":unittest.main(verbosity=2)
