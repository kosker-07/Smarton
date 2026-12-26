"""Read-only actual PostgreSQL catalog regression for owner policy version.

No authorization fixture, role opening, stored decision or policy mutation.
The mismatch test exercises the exact equality predicate with synthetic
composite values of the installed canonical row type, not persisted rows.
"""
def inspect(sql,admin,check):
    check("owner_manifest_actual_version_columns",sql(admin,"""SELECT
      count(*)=2 AND bool_and(atttypid='integer'::regtype AND attnotnull)
      AND NOT EXISTS(SELECT FROM pg_attribute WHERE attrelid='snapshot_v1.customer_strategy_manifest'::regclass AND attname='policy_version' AND NOT attisdropped)
      FROM pg_attribute WHERE attrelid='snapshot_v1.customer_strategy_manifest'::regclass
      AND attname IN ('run_policy_version','limit_version') AND NOT attisdropped""")=="t")
    check("owner_manifest_canonical_writer_bound_version",sql(admin,"""SELECT
      strpos(prosrc,'v.version<>r.policy_version')>0 AND
      strpos(prosrc,'VALUES(t,s,k,p.actor,r.operator,r.policy_version,l.version,expires,cap,e,now_at)')>0
      FROM pg_proc WHERE oid='snapshot_v1.approve_customer_strategy_manifest(text,text,timestamptz,bigint,jsonb)'::regprocedure""")=="t")
    check("owner_scope_exact_version_predicate",sql(admin,"""SELECT
      strpos(prosrc,'(m.owner_actor,m.operator_actor,m.run_policy_version) IS DISTINCT FROM (principal.actor,run.operator,run.policy_version)')>0
      AND strpos(prosrc,'l.version<>m.limit_version')>0
      AND strpos(prosrc,'m.policy_version')=0
      FROM pg_proc WHERE oid='current115_metadata_owner_v1.owner_scope(text,text,text,text,text,text,timestamptz)'::regprocedure""")=="t")
    check("owner_scope_policy_mismatch_predicate_rejects",sql(admin,"""SELECT bool_and(
      ((m.owner_actor,m.operator_actor,m.run_policy_version) IS DISTINCT FROM
       ('synthetic-owner','synthetic-operator',v.expected_version))=v.reject)
      FROM (VALUES (7,false),(8,true),(NULL::integer,true)) v(expected_version,reject)
      CROSS JOIN LATERAL jsonb_populate_record(NULL::snapshot_v1.customer_strategy_manifest,
        '{"owner_actor":"synthetic-owner","operator_actor":"synthetic-operator","run_policy_version":7}'::jsonb) m""")=="t")
    check("owner_scope_version_probe_dormant",sql(admin,"""SELECT
      NOT current115_metadata_owner_v1.enabled()
      AND NOT EXISTS(SELECT FROM current115_metadata_owner_v1.owner_decision)
      AND NOT EXISTS(SELECT FROM snapshot_v1.manifest_broker_binding)
      AND NOT EXISTS(SELECT FROM snapshot_v1.production_dispatch)
      AND NOT EXISTS(SELECT FROM snapshot_v1.production_usage_receipt)""")=="t")
