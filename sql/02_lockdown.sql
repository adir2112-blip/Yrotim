-- Yrotim security — PHASE 2 (lockdown). Run ONLY after:
--   * 01_agent_rpcs_additive.sql is applied, AND
--   * the new index.html (agent RPCs) is live on GitHub Pages, AND
--   * the MANAGER-PAGE change (yirutim_pending_summary RPC) is live.
-- After this: anon cannot read/write any public table; managers (Supabase Auth users whose
-- email is an active row in yirutim_managers) keep full access via RLS; plaintext PINs are erased.

begin;

-- Keep a copy of the old policies (for manual restore), not readable by anon/authenticated
create table if not exists public._rls_policy_backup_20261208 as
  select now() as saved_at, * from pg_policies where schemaname = 'public';
alter table public._rls_policy_backup_20261208 enable row level security;
revoke all on public._rls_policy_backup_20261208 from anon, authenticated;

-- ---------- PIN: hash everything once more, then erase plaintext ----------
update public.agents
   set pin_hash = extensions.crypt(pin, extensions.gen_salt('bf', 8))
 where pin is not null and pin <> '';

create or replace function public.agents_hash_pin()
returns trigger language plpgsql
set search_path = public, extensions
as $$
begin
  if new.pin is not null and new.pin <> '' then
    if tg_op = 'INSERT' or new.pin is distinct from old.pin then
      new.pin_hash := extensions.crypt(new.pin, extensions.gen_salt('bf', 8));
    end if;
  end if;
  new.pin := null;     -- plaintext never stored
  return new;
end $$;

alter table public.agents alter column pin drop not null;
update public.agents set pin = null where pin is not null;

-- ---------- RLS on every public table; drop old (open) policies on Yrotim tables ----------
do $$
declare t text; p record;
begin
  for t in select c.relname from pg_class c join pg_namespace n on n.oid = c.relnamespace
            where n.nspname = 'public' and c.relkind in ('r','p')
  loop
    for p in select policyname from pg_policies where schemaname = 'public' and tablename = t loop
      execute format('drop policy %I on public.%I', p.policyname, t);
    end loop;
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all on public.%I from anon', t);
  end loop;
end $$;

-- Managers: full access to the data tables
do $$
declare t text;
begin
  foreach t in array array['yirutim','yirutim_history','agents','activity_quotas'] loop
    execute format(
      'create policy managers_all on public.%I for all to authenticated
         using (public.is_yirutim_manager()) with check (public.is_yirutim_manager())', t);
  end loop;
end $$;

-- Any other public table that is not server-only also stays manager-accessible
do $$
declare t text;
begin
  for t in select c.relname from pg_class c join pg_namespace n on n.oid = c.relnamespace
            where n.nspname = 'public' and c.relkind in ('r','p')
              and c.relname not in ('yirutim','yirutim_history','agents','activity_quotas','yirutim_managers',
                                    'agent_sessions','agent_login_attempts','_rls_policy_backup_20261208')
  loop
    execute format(
      'create policy managers_all on public.%I for all to authenticated
         using (public.is_yirutim_manager()) with check (public.is_yirutim_manager())', t);
  end loop;
end $$;

-- yirutim_managers: a signed-in user may read only his own row (used by the login check)
create policy self_read on public.yirutim_managers for select to authenticated
  using (lower(email) = lower(coalesce(auth.jwt() ->> 'email', '')));
revoke insert, update, delete on public.yirutim_managers from authenticated;

-- agents: managers must not read pin / pin_hash (4-digit bcrypt is brute-forceable offline)
revoke select, insert, update on public.agents from authenticated;
grant select (id, name, depts, active) on public.agents to authenticated;
grant insert (id, name, pin, depts, active) on public.agents to authenticated;
grant update (name, pin, depts, active) on public.agents to authenticated;
grant delete on public.agents to authenticated;

-- anon: nothing on tables/sequences, now or for future tables
revoke all on all tables in schema public from anon;
revoke all on all sequences in schema public from anon;
alter default privileges in schema public revoke all on tables from anon;
alter default privileges in schema public revoke all on sequences from anon;

commit;

notify pgrst, 'reload schema';

-- Verify (run separately, expect: every row rls_enabled = true, no anon grants):
-- select relname, relrowsecurity from pg_class c join pg_namespace n on n.oid=c.relnamespace where nspname='public' and relkind='r';
-- select table_name, privilege_type from information_schema.role_table_grants where table_schema='public' and grantee='anon';
