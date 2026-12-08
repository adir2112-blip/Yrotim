-- Yrotim security — PREFLIGHT (read-only). Run in the Supabase SQL editor BEFORE 01.
-- Save the output (it is the only record of the current policies/grants for rollback).

-- 1) Tables in public + RLS state
select c.relname as table_name, c.relrowsecurity as rls_enabled, c.relforcerowsecurity as rls_forced
from pg_class c join pg_namespace n on n.oid = c.relnamespace
where n.nspname = 'public' and c.relkind in ('r','p')
order by 1;

-- 2) Existing policies (will be dropped by 02 on the Yrotim tables)
select tablename, policyname, permissive, roles, cmd, qual, with_check
from pg_policies where schemaname = 'public' order by 1, 2;

-- 3) Column types the RPCs rely on (expect: yirutim.id uuid, agents.id integer/bigint,
--    agents.depts text[] or jsonb, yirutim_history.changed_at with a default)
select table_name, column_name, data_type, is_nullable, column_default
from information_schema.columns
where table_schema = 'public'
  and table_name in ('yirutim','yirutim_history','agents','yirutim_managers','activity_quotas')
order by table_name, ordinal_position;

-- 4) Table grants to anon / authenticated
select table_name, grantee, string_agg(privilege_type, ',' order by privilege_type) as privs
from information_schema.role_table_grants
where table_schema = 'public' and grantee in ('anon','authenticated')
group by 1, 2 order by 1, 2;

-- 5) Every manager auth user must have a matching active yirutim_managers row (by email)
select u.email, m.email is not null as in_managers, m.active
from auth.users u left join public.yirutim_managers m on lower(m.email) = lower(u.email)
order by 2, 1;
