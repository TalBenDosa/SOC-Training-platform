-- 0125: who may isolate a host is the exercise admin's choice (Tal, 2026-11-29).
--
-- The builder stores team_sessions.config.isolation:
--   absent / 'senior'  an analyst asks, the senior on shift approves (0104, 0107). Unchanged.
--   'anyone'           every analyst isolates on their own authority: Tier-1 may ask too, and a
--                      request is approved at once by the requester (auto: 'open_policy').
--
-- Same rule as src/lib/team/isolationApproval.ts (isolationApprovers, canIsolateRole).
--
--   1. team_isolation_open(session): the session runs the 'anyone' policy.
--   2. team_isolation_can_approve: the 0107 body, plus "a seated analyst approves their own
--      request under the open policy". Approving somebody else's request is unchanged.
--   3. team_isolation_auto_approve: says which rule approved (shift_senior | open_policy).
--   4. Tier-1 may send isolation.requested (role gate), and team_isolation_validate refuses it
--      unless the session runs the open policy. Both are patches of the one line in the stored
--      definition (the functions are long and the dev line's too); idempotent, loud if not found.
--
-- Verify (staging): scratchpad apply-0125.cjs runs every case in one transaction.

create or replace function public.team_isolation_open(p_session uuid)
returns boolean language sql stable security definer set search_path = public as $$
  select coalesce((select config->>'isolation' = 'anyone' from public.team_sessions where id = p_session), false)
$$;

create or replace function public.team_isolation_can_approve(p_session uuid, p_user uuid, p_requester uuid)
returns boolean language plpgsql stable security definer set search_path = public as $$
declare
  v_role text;
  v_tier text;
begin
  if p_user is null then return false; end if;
  select role into v_role from public.team_session_members
   where session_id = p_session and user_id = p_user and status <> 'left';
  if v_role is null then return false; end if;
  -- The exercise admin may do everything (0106: only a seat holder who may hold it).
  if v_role = 'instructor' then return public.team_can_hold_staff_seat(p_session, p_user); end if;
  -- 0125: under the open policy an analyst isolates on their own authority.
  if p_user = p_requester and v_role in ('t1','t2','t3') and public.team_isolation_open(p_session) then return true; end if;
  v_tier := public.team_isolation_senior_tier(p_session, p_user);
  -- The requester is the senior on shift: their own authority (a Tier-2 never is).
  if p_user = p_requester then
    return (v_tier = 'mgr' and v_role in ('mgr','lead')) or (v_tier = 't3' and v_role = 't3');
  end if;
  if v_tier = 'mgr' then return v_role in ('mgr','lead'); end if;
  if v_tier = 't3'  then return v_role = 't3'; end if;
  return false;   -- nobody senior on shift: the exercise admin only (above)
end $$;

-- AFTER INSERT on a request: whoever may approve their own request has, by asking, decided.
create or replace function public.team_isolation_auto_approve() returns trigger
  language plpgsql security definer set search_path = public as $$
begin
  if NEW.actor_id is not null and public.team_isolation_can_approve(NEW.session_id, NEW.actor_id, NEW.actor_id) then
    perform public.team_insert_event(NEW.session_id, NEW.actor_id, NEW.role, 'isolation.approved',
      jsonb_build_object('request_seq', NEW.seq, 'auto',
        case when public.team_isolation_open(NEW.session_id) and NEW.role in ('t1','t2') then 'open_policy' else 'shift_senior' end));
  end if;
  return NEW;
end $$;

do $mig$
declare
  v_def text;
  v_new text;
begin
  -- 4a. the role gate: Tier-1 may send the request (the validate trigger decides per session).
  select pg_get_functiondef(p.oid) into v_def from pg_proc p join pg_namespace n on n.oid = p.pronamespace
   where n.nspname = 'public' and p.proname = 'session_action_allowed';
  if v_def is null then raise exception '0125: session_action_allowed not found'; end if;
  if v_def !~ $re$'isolation\.requested'\s+then p_role in \('t1','t2','t3','instructor'\)$re$ then
    v_new := regexp_replace(v_def,
      $re$('isolation\.requested'\s+then p_role in \()'t2','t3','instructor'\)$re$,
      $new$\1't1','t2','t3','instructor')$new$);
    if v_new = v_def then raise exception '0125: the isolation.requested gate line was not found'; end if;
    execute v_new;
  end if;

  -- 4b. the shape check: a Tier-1 request only under the open policy.
  select pg_get_functiondef('public.team_isolation_validate()'::regprocedure) into v_def;
  if position('team_isolation_open' in v_def) = 0 then
    v_new := regexp_replace(v_def,
      $re$(if NEW\.type = 'isolation\.requested' then)$re$,
      $new$\1
    if NEW.role = 't1' and not public.team_isolation_open(NEW.session_id) then
      raise exception 'action_not_allowed: isolation.requested for role t1 in this exercise';
    end if;$new$);
    if v_new = v_def then raise exception '0125: the isolation.requested branch was not found in team_isolation_validate'; end if;
    execute v_new;
  end if;
end
$mig$;

-- grants: server-side only (as 0107)
revoke all on function public.team_isolation_open(uuid)                     from public, anon, authenticated;
revoke all on function public.team_isolation_can_approve(uuid, uuid, uuid)  from public, anon, authenticated;
revoke all on function public.team_isolation_auto_approve()                 from public, anon, authenticated;
grant execute on function public.team_isolation_open(uuid)                    to service_role;
grant execute on function public.team_isolation_can_approve(uuid, uuid, uuid) to service_role;
