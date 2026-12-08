-- ROLLBACK of 02_lockdown.sql — reopens the tables to anon/authenticated (previous effective state).
-- The NEW index.html keeps working after this (it uses the RPCs from 01).
-- NOTE: plaintext PINs erased by 02 cannot be restored; agents keep logging in via pin_hash.
--       The OLD index.html (browser PIN compare) will NOT work after 02, even after this rollback.
-- Exact old policies are saved in public._rls_policy_backup_20261208 if they need re-creating.

begin;

-- trigger back to phase-1 behaviour (keep plaintext pin when a manager sets one)
create or replace function public.agents_hash_pin()
returns trigger language plpgsql
set search_path = public, extensions
as $$
begin
  if new.pin is not null and new.pin <> ''
     and (tg_op = 'INSERT' or new.pin is distinct from old.pin) then
    new.pin_hash := extensions.crypt(new.pin, extensions.gen_salt('bf', 8));
  end if;
  return new;
end $$;

drop policy if exists self_read on public.yirutim_managers;

do $$
declare t text;
begin
  for t in select c.relname from pg_class c join pg_namespace n on n.oid = c.relnamespace
            where n.nspname = 'public' and c.relkind in ('r','p')
              and c.relname not in ('agent_sessions','agent_login_attempts','_rls_policy_backup_20261208')
  loop
    execute format('drop policy if exists managers_all on public.%I', t);
    execute format('alter table public.%I disable row level security', t);
    execute format('grant all on public.%I to anon, authenticated', t);
  end loop;
end $$;

grant all on all sequences in schema public to anon, authenticated;
revoke all on sequence public.agent_login_attempts_id_seq from anon, authenticated;
alter default privileges in schema public grant all on tables to anon;
alter default privileges in schema public grant all on sequences to anon;

commit;

notify pgrst, 'reload schema';
