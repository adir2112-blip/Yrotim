-- ROLLBACK of 01_agent_rpcs_additive.sql. Only valid if 02 was never applied
-- (or was rolled back AND plaintext PINs were re-entered) — the old client needs agents.pin.
-- Also revert the index.html / MANAGER-PAGE client changes first.

begin;

drop function if exists public.yirutim_pending_summary();
drop function if exists public.agent_set_status(text, text, text);
drop function if exists public.agent_list_yirutim(text);
drop function if exists public.agent_logout(text);
drop function if exists public.agent_login(bigint, text);
drop function if exists public.agent_login_list();
drop function if exists public.is_yirutim_manager();
drop function if exists public._agent_depts(public.agents);
drop function if exists public._agent_from_token(text);
drop function if exists public._yir_activities();

drop table if exists public.agent_sessions;
drop table if exists public.agent_login_attempts;

drop trigger if exists agents_hash_pin on public.agents;
drop function if exists public.agents_hash_pin();
alter table public.agents drop column if exists pin_hash;

commit;

notify pgrst, 'reload schema';
