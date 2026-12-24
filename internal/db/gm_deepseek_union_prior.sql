SELECT 'function '||n.nspname||'.'||p.proname||'('||pg_get_function_identity_arguments(p.oid)||')' AS object,
 encode(sha256(convert_to(concat_ws('|',pg_get_functiondef(p.oid),pg_get_function_arguments(p.oid),pg_get_function_result(p.oid),p.proargmodes::text,pg_get_userbyid(p.proowner),
  (SELECT string_agg(coalesce(g.rolname,'PUBLIC')||':'||x.privilege_type||':'||x.is_grantable::text,',' ORDER BY coalesce(g.rolname,'PUBLIC') COLLATE "C",x.privilege_type,x.is_grantable)
   FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) x LEFT JOIN pg_roles g ON g.oid=x.grantee)),'UTF8')),'hex') AS digest
 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname||'.'||p.proname IN (@functions@)
UNION ALL
SELECT 'table snapshot_v1.'||c.relname,encode(sha256(convert_to(concat_ws('|',c.relkind::text,pg_get_userbyid(c.relowner),c.relrowsecurity::text,c.relforcerowsecurity::text,
  (SELECT string_agg(coalesce(g.rolname,'PUBLIC')||':'||x.privilege_type||':'||x.is_grantable::text,',' ORDER BY coalesce(g.rolname,'PUBLIC') COLLATE "C",x.privilege_type,x.is_grantable)
   FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) x LEFT JOIN pg_roles g ON g.oid=x.grantee),
  (SELECT string_agg(concat_ws(':',a.attname,format_type(a.atttypid,a.atttypmod),a.attnotnull::text,pg_get_expr(d.adbin,d.adrelid),
    (SELECT string_agg(coalesce(g.rolname,'PUBLIC')||':'||x.privilege_type||':'||x.is_grantable::text,',' ORDER BY coalesce(g.rolname,'PUBLIC') COLLATE "C",x.privilege_type,x.is_grantable) FROM aclexplode(a.attacl) x LEFT JOIN pg_roles g ON g.oid=x.grantee)),';' ORDER BY a.attnum)
   FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped),
  (SELECT string_agg(k.conname||':'||k.convalidated::text||':'||pg_get_constraintdef(k.oid),';' ORDER BY k.conname COLLATE "C") FROM pg_constraint k WHERE k.conrelid=c.oid),
  (SELECT string_agg(t.tgenabled::text||':'||pg_get_triggerdef(t.oid),';' ORDER BY t.tgname COLLATE "C") FROM pg_trigger t WHERE t.tgrelid=c.oid AND NOT t.tgisinternal),
  (SELECT string_agg(concat_ws(':',p.policyname,p.permissive,(SELECT string_agg(r::text,',' ORDER BY r::text COLLATE "C") FROM unnest(p.roles) r),p.cmd,p.qual,'check',p.with_check),';' ORDER BY p.policyname COLLATE "C") FROM pg_policies p WHERE p.schemaname='snapshot_v1' AND p.tablename=c.relname)),'UTF8')),'hex')
 FROM pg_class c WHERE c.relnamespace='snapshot_v1'::regnamespace AND c.relkind IN ('r','p','v','m','f') AND c.relname IN (@tables@)
