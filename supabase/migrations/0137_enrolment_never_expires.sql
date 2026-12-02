-- 0137: enrolment never expires.
--
-- Tal's decision (2026-12-02): a student registers once with a class code and
-- stays enrolled. The 100-day affiliation clock from 0028 is retired.
--
-- 1. Clear every existing expiry, so students already past their 100 days
--    (and the Team Training seat checks in 0071/0073/0088/0106, which treat
--    null as "no expiry") let them straight back in.
-- 2. A trigger keeps the column null from now on, whatever writes it
--    (handle_new_user, attach_member_if_seat_available, renew_affiliation),
--    so no older function can restart the clock.

update public.org_members
set affiliation_expires_at = null
where affiliation_expires_at is not null;

create or replace function public.org_members_no_affiliation_expiry()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  new.affiliation_expires_at := null;
  return new;
end;
$$;

drop trigger if exists org_members_no_affiliation_expiry on public.org_members;
create trigger org_members_no_affiliation_expiry
  before insert or update of affiliation_expires_at on public.org_members
  for each row execute function public.org_members_no_affiliation_expiry();

-- Verify:
--   select count(*) from public.org_members where affiliation_expires_at is not null;  -- 0
