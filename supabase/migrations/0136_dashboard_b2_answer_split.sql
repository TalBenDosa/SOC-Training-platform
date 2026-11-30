-- 0136: Stage B2 of the solo SOC Dashboard (dashboard review 2026-11-29, wave 0 item 0.1).
--
-- NOT APPLIED ANYWHERE. Tal runs it (staging first, then prod) BEFORE the B2 code is pushed.
-- Numbered 0136 because 0126-0135 are already taken on other branches (0126 legacy catalog RLS,
-- 0130-0135 the B2C auth/scale wave); main is at 0125.
--
-- 1. SEC-008: a college-authored live-feed company (content_companies, 0044) carried its attack
--    story, with every answer field (verdicts, FP explanations, baseline flags), inside a row that
--    every member of the org can SELECT from the browser. 0044's reasoning ("the static story already
--    ships to the browser") no longer holds: since B2 the server runs the feed and no story reaches
--    the browser. The story moves to content_company_stories, which has RLS and no policy, and no
--    grant to anon or authenticated: only the service role (the /api/dashboard/shift routes) reads it.
--    content_companies keeps the profile and the noise. A trigger splits every later write, so the
--    authoring route (/api/org/content/companies, service role) keeps writing one document.
--
-- 2. GRADE-015: "company secured" (user_progress.cleared_companies) was written by the browser, from
--    its own pass count. The incident-report grader now writes it with the service role on a training's
--    second credited catch, and the browser's write of that column is revoked (the other user_progress
--    columns the browser keeps writing: streak_freezes, last_session).
--
-- Idempotent. Verify after applying:
--   select relrowsecurity from pg_class where relname = 'content_company_stories';                 -- true
--   select count(*) from pg_policies where tablename = 'content_company_stories';                  -- 0
--   select has_table_privilege('authenticated', 'public.content_company_stories', 'select');       -- false
--   select count(*) from public.content_companies where content ? 'story';                        -- 0
--   select count(*) from public.content_company_stories;                                          -- = authored companies
--   select has_column_privilege('authenticated', 'public.user_progress', 'cleared_companies', 'update'); -- false
--   select has_column_privilege('authenticated', 'public.user_progress', 'streak_freezes', 'update');    -- true

begin;

-- ── 1. content_company_stories ────────────────────────────────────────────────
create table if not exists public.content_company_stories (
  company_id  text primary key
              references public.content_companies(id) on delete cascade deferrable initially deferred,
  story       jsonb not null,
  updated_at  timestamptz not null default now()
);

alter table public.content_company_stories enable row level security;
-- No policies on purpose: only the service role reads or writes a story.
revoke all on public.content_company_stories from anon, authenticated;

-- Move every existing story out of the browser-readable row.
insert into public.content_company_stories (company_id, story)
  select id, content->'story' from public.content_companies where content ? 'story'
on conflict (company_id) do update set story = excluded.story, updated_at = now();
update public.content_companies set content = content - 'story' where content ? 'story';

-- Every later write: the story goes to its own table, the browser-readable row keeps the rest.
create or replace function public.content_companies_split_story()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  if new.content ? 'story' then
    insert into public.content_company_stories (company_id, story)
      values (new.id, new.content->'story')
    on conflict (company_id) do update set story = excluded.story, updated_at = now();
    new.content := new.content - 'story';
  end if;
  return new;
end;
$$;
revoke all on function public.content_companies_split_story() from public, anon, authenticated;

drop trigger if exists content_companies_split_story on public.content_companies;
create trigger content_companies_split_story before insert or update on public.content_companies
  for each row execute function public.content_companies_split_story();

-- ── 2. user_progress.cleared_companies: written by the server only ────────────
-- Column grants: the browser keeps writing its own row's other columns; cleared_companies is left out.
revoke insert, update on public.user_progress from authenticated;
grant insert (user_id, org_id, streak_freezes, last_session) on public.user_progress to authenticated;
grant update (user_id, org_id, streak_freezes, last_session) on public.user_progress to authenticated;

commit;
