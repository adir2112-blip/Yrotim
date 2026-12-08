-- Yrotim security — PHASE 1 (additive, backward compatible).
-- Safe to run while the OLD index.html is live: nothing is revoked, no RLS is enabled,
-- agents.pin is kept (old client still compares it in the browser).
-- Adds: pin_hash (bcrypt) + trigger, agent sessions/throttle tables, agent RPCs,
--       manager check function, a PII-free summary RPC for MANAGER-PAGE.

begin;

create extension if not exists pgcrypto with schema extensions;

-- ---------- PIN hash ----------
alter table public.agents add column if not exists pin_hash text;

-- Phase-1 trigger: keep pin_hash in sync whenever a manager sets/changes a pin.
-- (Phase 2 replaces this function so the plaintext pin is also cleared.)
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

drop trigger if exists agents_hash_pin on public.agents;
create trigger agents_hash_pin before insert or update on public.agents
  for each row execute function public.agents_hash_pin();

update public.agents
   set pin_hash = extensions.crypt(pin, extensions.gen_salt('bf', 8))
 where pin is not null and pin <> '';

-- ---------- sessions + login throttle (server-only tables) ----------
create table if not exists public.agent_sessions (
  token_hash  text primary key,            -- sha256 of the token; raw token never stored
  agent_id    bigint not null,
  created_at  timestamptz not null default now(),
  expires_at  timestamptz not null
);
create index if not exists agent_sessions_agent_idx on public.agent_sessions (agent_id);

create table if not exists public.agent_login_attempts (
  id        bigserial primary key,
  agent_id  bigint not null,
  ok        boolean not null,
  at        timestamptz not null default now()
);
create index if not exists agent_login_attempts_idx on public.agent_login_attempts (agent_id, at);
create index if not exists agent_login_attempts_at_idx on public.agent_login_attempts (at);

alter table public.agent_sessions enable row level security;        -- no policies: only SECURITY DEFINER code
alter table public.agent_login_attempts enable row level security;
revoke all on public.agent_sessions, public.agent_login_attempts from anon, authenticated;
revoke all on sequence public.agent_login_attempts_id_seq from anon, authenticated;

-- ---------- helpers (not callable from the API) ----------
-- Keep in sync with ACTIVITIES in index.html
create or replace function public._yir_activities()
returns text[] language sql immutable
as $$ select array['כללית אקטיב','עובדים בריא','לאומית FIT','מעוף לעמית','מעוף מכירות','מאוחדת','איכילוב וול']::text[] $$;

create or replace function public._agent_from_token(p_token text)
returns public.agents language sql stable security definer
set search_path = public, extensions
as $$
  select a.*
    from public.agent_sessions s
    join public.agents a on a.id = s.agent_id
   where s.token_hash = encode(extensions.digest(coalesce(p_token, ''), 'sha256'), 'hex')
     and s.expires_at > now()
     and a.active is true
   limit 1
$$;

-- Same rule as the client: agent depts ∩ ACTIVITIES; empty = all activities
create or replace function public._agent_depts(p_agent public.agents)
returns text[] language sql stable
as $$
  select coalesce(array(
    select d from jsonb_array_elements_text(
      case when jsonb_typeof(to_jsonb(p_agent.depts)) = 'array' then to_jsonb(p_agent.depts) else '[]'::jsonb end) d
     where d = any(public._yir_activities())), '{}'::text[])
$$;

create or replace function public.is_yirutim_manager()
returns boolean language sql stable security definer
set search_path = public
as $$
  select exists (
    select 1 from public.yirutim_managers m
     where lower(m.email) = lower(coalesce(auth.jwt() ->> 'email', ''))
       and m.active is true)
$$;

revoke all on function public._yir_activities() from public, anon, authenticated;
revoke all on function public._agent_from_token(text) from public, anon, authenticated;
revoke all on function public._agent_depts(public.agents) from public, anon, authenticated;
revoke all on function public.agents_hash_pin() from public, anon, authenticated;
revoke all on function public.is_yirutim_manager() from public, anon;
grant execute on function public.is_yirutim_manager() to authenticated;

-- ---------- agent RPCs (anon-callable) ----------
-- Login screen list: id + name of active agents only
create or replace function public.agent_login_list()
returns table (id bigint, name text) language sql stable security definer
set search_path = public
as $$ select a.id::bigint, a.name::text from public.agents a where a.active is true order by a.name $$;

-- Login: bcrypt check, 5 failures / 15 min per agent (counted since last success),
-- global breaker at 100 failures / 15 min. Returns an opaque 12h token.
create or replace function public.agent_login(p_agent_id bigint, p_pin text)
returns jsonb language plpgsql volatile security definer
set search_path = public, extensions
as $$
declare
  v_agent public.agents;
  v_fails int;
  v_global int;
  v_last_ok timestamptz;
  v_token text;
begin
  select * into v_agent from public.agents where id = p_agent_id and active is true;
  if not found then
    return jsonb_build_object('ok', false, 'error', 'bad_credentials');
  end if;

  select count(*) into v_global from public.agent_login_attempts
   where not ok and at > now() - interval '15 minutes';
  if v_global >= 100 then
    return jsonb_build_object('ok', false, 'error', 'locked');
  end if;

  select max(at) into v_last_ok from public.agent_login_attempts where agent_id = p_agent_id and ok;
  select count(*) into v_fails from public.agent_login_attempts
   where agent_id = p_agent_id and not ok
     and at > greatest(now() - interval '15 minutes', coalesce(v_last_ok, '-infinity'::timestamptz));
  if v_fails >= 5 then
    return jsonb_build_object('ok', false, 'error', 'locked');
  end if;

  if v_agent.pin_hash is null or p_pin is null
     or extensions.crypt(p_pin, v_agent.pin_hash) <> v_agent.pin_hash then
    insert into public.agent_login_attempts (agent_id, ok) values (p_agent_id, false);
    return jsonb_build_object('ok', false, 'error', 'bad_credentials');
  end if;

  insert into public.agent_login_attempts (agent_id, ok) values (p_agent_id, true);
  delete from public.agent_sessions where expires_at < now();
  delete from public.agent_login_attempts where at < now() - interval '2 days';

  v_token := encode(extensions.gen_random_bytes(32), 'hex');
  insert into public.agent_sessions (token_hash, agent_id, expires_at)
  values (encode(extensions.digest(v_token, 'sha256'), 'hex'), v_agent.id, now() + interval '12 hours');

  return jsonb_build_object(
    'ok', true,
    'token', v_token,
    'agent', jsonb_build_object('id', v_agent.id, 'name', v_agent.name,
                                'depts', coalesce(to_jsonb(v_agent.depts), '[]'::jsonb)));
end $$;

create or replace function public.agent_logout(p_token text)
returns void language sql volatile security definer
set search_path = public, extensions
as $$
  delete from public.agent_sessions
   where token_hash = encode(extensions.digest(coalesce(p_token, ''), 'sha256'), 'hex')
$$;

-- Pending rows for the agent's activities (same filter as the agent page today).
-- Returns full yirutim rows; client pages with .order('id').range() (sbAll).
create or replace function public.agent_list_yirutim(p_token text)
returns setof public.yirutim language plpgsql stable security definer
set search_path = public, extensions
as $$
declare
  v_agent public.agents;
  v_depts text[];
begin
  v_agent := public._agent_from_token(p_token);
  if v_agent.id is null then
    raise exception 'invalid_session';
  end if;
  v_depts := public._agent_depts(v_agent);
  return query
    select y.* from public.yirutim y
     where y.status = 'טרם טופל'
       and (cardinality(v_depts) = 0 or y.activity = any(v_depts));
end $$;

-- Agent marks a pending row as handled / no answer; history row written server-side.
create or replace function public.agent_set_status(p_token text, p_id text, p_status text)
returns jsonb language plpgsql volatile security definer
set search_path = public, extensions
as $$
declare
  v_agent public.agents;
  v_depts text[];
  r public.yirutim;
begin
  v_agent := public._agent_from_token(p_token);
  if v_agent.id is null then
    raise exception 'invalid_session';
  end if;
  if p_status is null or p_status not in ('טופל', 'אין מענה') then
    return jsonb_build_object('ok', false, 'error', 'bad_status');
  end if;

  select * into r from public.yirutim y where y.id::text = p_id for update;
  if not found then
    return jsonb_build_object('ok', false, 'error', 'not_found');
  end if;

  v_depts := public._agent_depts(v_agent);
  if cardinality(v_depts) > 0 and not (r.activity = any(v_depts)) then
    return jsonb_build_object('ok', false, 'error', 'forbidden');
  end if;
  if r.status is distinct from 'טרם טופל' then
    return jsonb_build_object('ok', false, 'error', 'already_handled', 'handled_by', r.handled_by);
  end if;

  update public.yirutim
     set status = p_status, status_changed_at = now(), handled_by = v_agent.name
   where id = r.id;

  insert into public.yirutim_history (yirutim_id, phone, name, activity, old_status, new_status, agent_name)
  values (r.id, r.phone, r.name, r.activity, r.status, p_status, v_agent.name);

  return jsonb_build_object('ok', true);
end $$;

-- MANAGER-PAGE (TV / dashboards): per-activity counts only, no names/phones.
create or replace function public.yirutim_pending_summary()
returns table (activity text, total bigint, waiting bigint, oldest_waiting timestamptz)
language sql stable security definer
set search_path = public
as $$
  select coalesce(y.activity, '—')::text,
         count(*)::bigint,
         count(*) filter (where y.status = 'טרם טופל')::bigint,
         min(y.created_at) filter (where y.status = 'טרם טופל')
    from public.yirutim y
   group by 1
$$;

revoke all on function public.agent_login_list() from public;
revoke all on function public.agent_login(bigint, text) from public;
revoke all on function public.agent_logout(text) from public;
revoke all on function public.agent_list_yirutim(text) from public;
revoke all on function public.agent_set_status(text, text, text) from public;
revoke all on function public.yirutim_pending_summary() from public;
grant execute on function public.agent_login_list() to anon, authenticated;
grant execute on function public.agent_login(bigint, text) to anon, authenticated;
grant execute on function public.agent_logout(text) to anon, authenticated;
grant execute on function public.agent_list_yirutim(text) to anon, authenticated;
grant execute on function public.agent_set_status(text, text, text) to anon, authenticated;
grant execute on function public.yirutim_pending_summary() to anon, authenticated;

commit;

notify pgrst, 'reload schema';
