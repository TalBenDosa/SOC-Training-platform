-- 0152: Run and play (Tal, 2026-12-06). The organization admin who opens a team exercise may hold a
-- playing seat (Tier-1, Tier-2, Tier-3 or SOC Manager) instead of the instructor seat. While the shift
-- is open (lobby, running, paused) such an admin must not read the answer key, so the staff read of
-- session_injects (expected_action, the attack rows) skips the sessions where the caller plays.
-- After the shift ends the admin reads everything again (debrief).
--
-- Idempotent: create or replace, drop policy if exists.
-- Verify (staging):
--   select public.team_plays_blind('<session>');                 -- as a playing admin: true

create or replace function public.team_plays_blind(p_session uuid) returns boolean
  language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.team_session_members m
      join public.team_sessions s on s.id = m.session_id
     where m.session_id = p_session and m.user_id = auth.uid()
       and m.role not in ('instructor', 'observer') and m.status <> 'left'
       and s.status in ('lobby', 'running', 'paused'))
$$;
revoke execute on function public.team_plays_blind(uuid) from public, anon;
grant  execute on function public.team_plays_blind(uuid) to authenticated;

drop policy if exists session_injects_staff_read on public.session_injects;
create policy session_injects_staff_read on public.session_injects for select to authenticated
  using (session_id in (select public.team_staff_sessions()) and not public.team_plays_blind(session_id));
