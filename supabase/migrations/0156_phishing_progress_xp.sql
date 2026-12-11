-- HACK THE SOC :: 0156: Phishing Investigation XP, first attempt only
-- ---------------------------------------------------------------------------
-- Tal's decision (2026-12-11, phishing playtest W2-6): a phishing case earns XP
-- once, from the FIRST graded attempt, computed on the server. The second attempt
-- comes after the debrief (the answers are known by then), so it must never raise
-- the XP.
--
-- Same pattern as the other server-authoritative XP sources (0070 quiz_progress,
-- 0078 graded_first_answers, 0087 team_session_xp):
--   * phishing_progress holds one row per (user, case). It is written ONLY by
--     record_phishing_attempt(), called by POST /api/phishing/[id]/grade with the
--     service role after the server graded the submission against the server-only
--     key. Clients may read their own rows and write nothing.
--   * xp_earned and first_score are set by the first insert and never updated.
--   * recompute_user_xp() (sole writer of profiles.xp) gains the phishing term.
--
-- NON-DESTRUCTIVE: the table starts empty, so every profiles.xp is unchanged when
-- this runs. Idempotent. NOT APPLIED to any database (needs Tal's OK; staging
-- first, then prod, code after the migration).

-- ── 1. Table ─────────────────────────────────────────────────────────────────
create table if not exists public.phishing_progress (
    user_id      uuid    not null references auth.users(id) on delete cascade,
    case_id      text    not null check (char_length(case_id) between 1 and 120),
    org_id       uuid,
    first_score  integer not null check (first_score between 0 and 100),
    xp_earned    integer not null default 0 check (xp_earned between 0 and 1000),  -- from the first attempt only
    best_score   integer not null check (best_score between 0 and 100),
    last_score   integer not null check (last_score between 0 and 100),
    attempts     integer not null default 1 check (attempts >= 1),
    first_at     timestamptz not null default now(),
    last_at      timestamptz not null default now(),
    primary key (user_id, case_id)
);
create index if not exists phishing_progress_user_idx on public.phishing_progress(user_id);

-- ── 2. RLS: read your own rows; no client writes at all ──────────────────────
alter table public.phishing_progress enable row level security;
drop policy if exists phishing_progress_read_own on public.phishing_progress;
create policy phishing_progress_read_own on public.phishing_progress
  for select to authenticated
  using (user_id = auth.uid());
revoke all on public.phishing_progress from anon;
revoke insert, update, delete on public.phishing_progress from authenticated;
grant select on public.phishing_progress to authenticated;
grant all on public.phishing_progress to service_role;

-- ── 3. Recompute: 0087 body plus the phishing term ───────────────────────────
create or replace function public.recompute_user_xp(p_user uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  v_records integer;
  v_offset  integer;
begin
  perform pg_advisory_xact_lock(hashtext('xp:' || p_user::text));

  -- Rooms + scenarios (BEST attempt per slug, 0077) + standalone quizzes (best
  -- attempt, server-graded, 0070) + lessons (first completion after a recorded
  -- quiz pass, 0074) + team exercises (server-computed per session, 0087)
  -- + phishing investigations (first attempt per case, server-graded, 0156).
  -- Dashboard practice stays excluded.
  select
      coalesce((select sum(xp_earned) from public.room_progress where user_id = p_user), 0)
    + coalesce((select sum(best) from (
                  select max(xp_earned) as best from public.scenario_history
                   where user_id = p_user group by slug) s), 0)
    + coalesce((select sum(xp_earned) from public.quiz_progress     where user_id = p_user), 0)
    + coalesce((select sum(xp_earned) from public.lesson_progress   where user_id = p_user), 0)
    + coalesce((select sum(xp)        from public.team_session_xp   where user_id = p_user), 0)
    + coalesce((select sum(xp_earned) from public.phishing_progress where user_id = p_user), 0)
  into v_records;

  select coalesce(xp_offset, 0) into v_offset from public.profiles where id = p_user;

  perform set_config('app.xp_recompute', 'on', true);
  update public.profiles
     set xp = greatest(0, v_offset + v_records)
   where id = p_user;
  perform set_config('app.xp_recompute', 'off', true);
end;
$$;
revoke execute on function public.recompute_user_xp(uuid) from public, anon, authenticated;
grant  execute on function public.recompute_user_xp(uuid) to service_role;

-- ── 4. Keep xp current when a row is added or removed (xp_earned never changes) ──
drop trigger if exists phishing_progress_recompute_xp on public.phishing_progress;
create trigger phishing_progress_recompute_xp
  after insert or delete on public.phishing_progress
  for each row execute function public.trg_recompute_user_xp();

-- ── 5. The only writer (grade route, service role) ───────────────────────────
-- The first call inserts the row with the first score and its XP. Every later call
-- only counts the attempt and keeps best/last; first_score and xp_earned stay.
-- Two first attempts at once: the insert races on the primary key, exactly one
-- wins, the other becomes a later attempt.
create or replace function public.record_phishing_attempt(
  p_user uuid, p_case text, p_org uuid, p_score integer, p_xp integer)
returns table(first_attempt boolean, first_score integer, xp_earned integer, attempts integer, total_xp integer)
language plpgsql
security definer
set search_path = public
as $$
declare
  v_score integer := least(greatest(coalesce(p_score, 0), 0), 100);
  v_xp    integer := least(greatest(coalesce(p_xp, 0), 0), 1000);
  v_rows  integer := 0;
  v_first boolean := false;
begin
  insert into public.phishing_progress as p
      (user_id, case_id, org_id, first_score, xp_earned, best_score, last_score, attempts)
  values (p_user, p_case, p_org, v_score, v_xp, v_score, v_score, 1)
  on conflict (user_id, case_id) do nothing;
  get diagnostics v_rows = row_count;
  v_first := v_rows > 0;

  if not v_first then
    update public.phishing_progress p
       set attempts   = p.attempts + 1,
           best_score = greatest(p.best_score, v_score),
           last_score = v_score,
           last_at    = now()
     where p.user_id = p_user and p.case_id = p_case;
  end if;

  return query
    select v_first, p.first_score, p.xp_earned, p.attempts, pr.xp
      from public.phishing_progress p join public.profiles pr on pr.id = p.user_id
     where p.user_id = p_user and p.case_id = p_case;
end;
$$;
revoke execute on function public.record_phishing_attempt(uuid, text, uuid, integer, integer) from public, anon, authenticated;
grant  execute on function public.record_phishing_attempt(uuid, text, uuid, integer, integer) to service_role;

-- ── Verification ─────────────────────────────────────────────────────────────
-- 1. No totals changed:   select count(*) from public.phishing_progress;  -- 0
-- 2. Client cannot write: as authenticated, insert into phishing_progress -> permission denied.
-- 3. First attempt counts once:
--      select * from public.record_phishing_attempt('<uid>', 'case-a', null, 40, 20);  -- first_attempt t, xp 20
--      select * from public.record_phishing_attempt('<uid>', 'case-a', null, 95, 48);  -- first_attempt f, xp 20, attempts 2
--    profiles.xp rose by 20, not 48.
