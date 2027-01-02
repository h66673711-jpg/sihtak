-- SEHTAK | صحتك — Security & RLS Verification Suite (PASS/FAIL)
begin;
create temp table test_results (test_name text primary key, status text not null check (status in ('PASS', 'FAIL')), detail text not null default '');

insert into test_results (test_name, status, detail)
select 'T1_rls_enabled_all_tables',
  case when count(*) = 7 and bool_and(rowsecurity) then 'PASS' else 'FAIL' end,
  'tables_checked=' || count(*)::text
from pg_tables where schemaname = 'public' and tablename in ('user_roles','profiles','health_logs','articles','recipes','ads_config','audit_logs');

do $$
declare v_denied boolean := false;
begin
  perform set_config('request.jwt.claim.role', 'anon', true);
  perform set_config('request.jwt.claim.aal', 'aal1', true);
  set local role anon;
  begin
    perform public.admin_get_stats();
  exception when insufficient_privilege or raise_exception then v_denied := true;
  end;
  reset role;
  insert into test_results values ('T2_anon_denied_admin_rpc', case when v_denied then 'PASS' else 'FAIL' end, '');
end; $$;

do $$
declare v_denied boolean := false;
begin
  perform set_config('request.jwt.claim.role', 'authenticated', true);
  perform set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
  perform set_config('request.jwt.claim.aal', 'aal1', true);
  set local role authenticated;
  begin
    perform public.admin_set_user_role('22222222-2222-2222-2222-222222222222'::uuid, 'admin');
  exception when insufficient_privilege or raise_exception then v_denied := true;
  end;
  reset role;
  insert into test_results values ('T3_user_aal1_denied_set_role', case when v_denied then 'PASS' else 'FAIL' end, '');
end; $$;

insert into test_results (test_name, status, detail)
select 'T4_security_definer_search_path',
  case when count(*) > 0 and bool_and(exists (select 1 from unnest(p.proconfig) cfg where cfg like 'search_path=%')) then 'PASS' else 'FAIL' end,
  'fn_count=' || count(*)::text
from pg_proc p join pg_namespace n on n.oid = p.pronamespace
where n.nspname = 'public' and p.prosecdef = true
  and p.proname in ('user_role','is_admin_aal2','is_super_admin_aal2','guard_last_super_admin','admin_get_stats','admin_set_user_role','admin_upsert_ad_config','admin_upsert_article','admin_upsert_recipe');

select * from test_results order by test_name;
rollback;
