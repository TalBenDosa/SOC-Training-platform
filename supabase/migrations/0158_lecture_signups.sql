-- HACK THE SOC :: 0158: Lecture sign-ups from the public /lectures page
-- ---------------------------------------------------------------------------
-- Tal (2026-12-15): a public page where anyone signs up for the platform's live
-- lectures (email, role in their own words, company if they work at one). After
-- signing up they get the WhatsApp group link, where the viewing link is posted.
--
--   * One row per email address (stored lowercase). Signing up again updates the
--     role and company instead of adding a duplicate.
--   * Written ONLY by POST /api/lectures/signup with the service role, after the
--     server validated the body. No client may read or write: RLS on, no policies.
--   * Not linked to auth.users or to any organization: a sign-up is a contact,
--     not an account, and it never shows on either the B2C or the B2B side.
--
-- NON-DESTRUCTIVE: new empty table. Idempotent. NOT APPLIED to any database
-- (needs Tal's OK; staging first, then prod, code after the migration).

create table if not exists public.lecture_signups (
    id          uuid        primary key default gen_random_uuid(),
    email       text        not null unique
                            check (char_length(email) between 3 and 254 and email = lower(email)),
    role        text        not null check (char_length(role) between 2 and 100),
    company     text                 check (company is null or char_length(company) between 2 and 120),
    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now()
);
create index if not exists lecture_signups_created_idx on public.lecture_signups(created_at desc);

-- No client access at all: the service role bypasses RLS, everyone else sees nothing.
alter table public.lecture_signups enable row level security;
revoke all on public.lecture_signups from anon, authenticated;
