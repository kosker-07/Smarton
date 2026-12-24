"""The only complete order of a restore: believe the manifest, use the backup up,
then touch the target. Operator-only; never called by application startup."""
from .backup_manifest import verify
from .generation_record import DONE

def restore_backup(raw,files,record,restore,*,source_system,database,keys,now):
    """restore(said) loads the roles and runs fenced_restore. If it fails or the
    process dies, the attempt stays unresolved and nothing repeats by itself."""
    said=verify(raw,files,source_system=source_system,database=database,keys=keys,now=now,last_generation=record.floor())
    attempt=record.take(said)
    if restore(said) is not True:raise RuntimeError('restore unconfirmed')
    record.close(attempt,DONE)
    return attempt
