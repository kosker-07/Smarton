"""The only complete order of a restore: believe the manifest, write the attempt
down, then touch the target. Operator-only; never called by application startup.
The verified bytes themselves go to psql and pg_restore; nothing is read twice."""
import os,subprocess
from dataclasses import dataclass,field
from .backup_manifest import verify,watermark
from .fenced_restore import fenced_restore
from .restore_ledger import target_identity

class RestoreError(RuntimeError):
    """Fixed codes only."""

@dataclass(frozen=True,slots=True)
class Target:
    """One server. admin(database) opens an autocommit administrator connection."""
    system:str
    database:str
    owner:str
    host:str
    port:int
    user:str
    password:str=field(repr=False)
    admin:object=field(repr=False)
    prepare_operator:object=field(repr=False)
    quarantine:object=field(repr=False)
    inventory_sha256:object=field(repr=False)
    programs:str='/usr/lib/postgresql/16/bin'
    def _run(self,program,database,*args,data):
        done=subprocess.run([self.programs+'/'+program,'-h',self.host,'-p',str(self.port),'-U',self.user,'-d',database,*args],
            env={'PATH':'/usr/bin:/bin','PGPASSWORD':self.password,'LC_ALL':'C.UTF-8'},input=data,capture_output=True,timeout=600)
        if done.returncode:raise RestoreError(program+' failed')
    def confirm(self):
        with self.admin('postgres') as db:
            if db.execute('SELECT system_identifier::text,(SELECT count(*) FROM pg_database WHERE datname=%s) FROM pg_control_system()',(self.database,)).fetchone()!=(self.system,0):raise RestoreError('target identity')

def restore_backup(raw,files,ledger,target,*,source_system,database,keys,clock):
    """Any failure leaves the attempt unresolved; nothing repeats by itself."""
    if type(target) is not Target or type(files) is not dict or set(files)!={'archive','roles'}:raise RestoreError('arguments')
    archive,roles=files['archive'],files['roles']
    said=verify(raw,{'archive':archive,'roles':roles},source_system=source_system,database=database,keys=keys,now=clock(),last_generation=ledger.floor())
    target.confirm()
    step=ledger.start(said,target_identity(target.system,target.database))
    # The clock and the server are asked again right before the first change.
    if not said['capturedAt']<=clock()<said['expiresAt']:raise RestoreError('manifest expired')
    target.confirm()
    # The administrator exists there already, so psql may report that one role.
    target._run('psql','postgres','-X','-q',data=roles)
    target.prepare_operator()
    def load():
        target._run('pg_restore',target.database,'--exit-on-error','--single-transaction',data=archive)
        with target.admin(target.database) as db:
            if target.inventory_sha256(db)!=said['inventorySHA256']:raise RestoreError('inventory')
            if watermark(db)!=said['watermark']:raise RestoreError('watermark')
    if fenced_restore(target.admin,target.database,target.owner,load,target.quarantine) is not True:raise RestoreError('restore unconfirmed')
    ledger.done(step)
    return step
