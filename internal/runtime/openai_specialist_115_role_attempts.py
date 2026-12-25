"""Trusted review-only RPC adapter for exact corrected customer strategy 115."""
import re
from internal.skills.role_attempts import (RoleAttemptRepository, AttemptUnavailable,
    _SQL_CURRENT, _SQL_AUDIT, _SQL_CLAIM, _SQL_FINISH)
_MAP={value:value.replace("snapshot_v1.","snapshot_v1.specialist_",1) for value in (_SQL_CURRENT,_SQL_AUDIT,_SQL_CLAIM,_SQL_FINISH)}
_EXTRA=frozenset({
    "SELECT * FROM snapshot_v1.specialist_canonical_transport_candidate("+",".join(["%s"]*12)+")",
    "SELECT * FROM snapshot_v1.specialist_broker_consume_and_cipher(%s,%s,%s,%s,%s,%s)",
    "SELECT snapshot_v1.specialist_broker_wire_arm(%s,%s,%s,%s,%s,%s)",
    "SELECT snapshot_v1.specialist_broker_mark_unknown(%s,%s,%s,%s,%s,%s)",
})
class Specialist115RoleAttemptRepository(RoleAttemptRepository):
    def __init__(self,connections,key,role_job_loader,*,expected_database,enabled=False,profile="corrected-115-review"):
        if type(enabled) is not bool or type(getattr(key,"job_id",None)) is not str or not re.fullmatch(r"sp1-[a-f0-9]{48}-A(?:03|06|07|08|09|10|11|12)",key.job_id):
            raise ValueError("specialist isolated RPC configuration")
        if type(profile) is not str or (profile,expected_database) not in (("corrected-115-review","smarton"),("guarded-mixed-review","smarton_w07_service")):
            raise ValueError("specialist exact review database")
        super().__init__(connections,key,role_job_loader,expected_database=expected_database,
                         production_mode=enabled,provider_mode="openai")
    def _run(self,sql,args):
        if sql in _MAP: sql=_MAP[sql]
        elif sql not in _EXTRA: raise AttemptUnavailable("specialist legacy RPC denied")
        return super()._run(sql,args)
