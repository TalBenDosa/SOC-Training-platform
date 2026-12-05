-- HACK THE SOC :: 0138 — Paddle billing (self-serve individual subscriptions)
-- ===========================================================================
-- Tal's decision (2026-12-05): an individual who pays through Paddle gets a
-- PRIVATE environment of their own — one organization per subscription, with
-- as many seats as the subscription bought (1 for the Pro plan).
--
-- Nothing about the entry model changes: the buyer still comes in through an
-- email-bound invitation (0026/0029), and access is still decided by the
-- organization's status / expires_at (the licence gate in the middleware and
-- the access-token hook). Paddle only drives those two columns:
--
--   payment taken / renewed  → organizations.expires_at moves to the end of
--                              the paid period (+ a short grace window)
--   cancelled / paused       → the organization is expired / suspended, and
--                              the existing "Your access is paused" page shows
--
-- This file adds the two tables the webhook needs. Both are SERVICE-ROLE ONLY
-- (RLS on, zero policies = deny-all): every read and write goes through the
-- server (src/lib/billing), never through PostgREST with a user's token.

-- ── 1. One row per Paddle subscription ──────────────────────────────────────
create table if not exists public.billing_subscriptions (
  id                       uuid primary key default gen_random_uuid(),
  paddle_subscription_id   text not null unique,          -- sub_...
  paddle_customer_id       text not null,                 -- ctm_...
  customer_email           text,                          -- lower-cased; the invitation is bound to it
  -- The environment this subscription pays for. Null only between the first
  -- event and the end of provisioning (see provisioning_started_at).
  org_id                   uuid references public.organizations(id) on delete set null,
  -- Paddle's own status, stored as sent: active | trialing | past_due | paused | canceled
  status                   text not null,
  price_id                 text,                          -- pri_...
  product_id               text,                          -- pro_...
  quantity                 integer not null default 1 check (quantity > 0),
  billing_interval         text,                          -- month | year | ...
  currency_code            text,
  current_period_ends_at   timestamptz,
  -- Set when the customer asked to cancel at the end of the period (access
  -- continues until then).
  scheduled_cancel_at      timestamptz,
  canceled_at              timestamptz,
  -- occurred_at of the newest event applied. An older event that arrives late
  -- (Paddle does not guarantee order) is ignored.
  last_event_at            timestamptz,
  -- Provisioning claim: several events for a new subscription arrive within the
  -- same second; only the request that sets this creates the organization.
  provisioning_started_at  timestamptz,
  created_at               timestamptz not null default now(),
  updated_at               timestamptz not null default now()
);

create index if not exists billing_subscriptions_org_idx
  on public.billing_subscriptions (org_id);
create index if not exists billing_subscriptions_customer_idx
  on public.billing_subscriptions (paddle_customer_id, created_at desc);

alter table public.billing_subscriptions enable row level security;
revoke all on public.billing_subscriptions from anon, authenticated;

-- ── 2. Webhook idempotency ──────────────────────────────────────────────────
-- Paddle retries a notification until it gets a 2xx, and may deliver one twice.
-- The event id is inserted first; a duplicate fails on the primary key and the
-- event is acknowledged without being applied again.
create table if not exists public.billing_webhook_events (
  event_id      text primary key,                         -- evt_...
  event_type    text not null,
  occurred_at   timestamptz,
  received_at   timestamptz not null default now(),
  -- Null until the handler finished: a row left null is an event whose handling
  -- failed, and Paddle's retry of it is processed again.
  processed_at  timestamptz
);

alter table public.billing_webhook_events enable row level security;
revoke all on public.billing_webhook_events from anon, authenticated;

-- ── 3. Claim the provisioning of a subscription (atomic) ────────────────────
-- Returns true for exactly one caller while the subscription has no
-- organization yet. A claim older than two minutes is treated as abandoned
-- (the request that held it crashed) and can be taken again by a retry.
create or replace function public.billing_claim_provisioning(p_subscription text)
returns boolean
language plpgsql
security definer set search_path = public
as $$
declare v_count int;
begin
  update public.billing_subscriptions
  set provisioning_started_at = now()
  where paddle_subscription_id = p_subscription
    and org_id is null
    and (provisioning_started_at is null
         or provisioning_started_at < now() - interval '2 minutes');
  get diagnostics v_count = row_count;
  return v_count = 1;
end;
$$;

revoke all on function public.billing_claim_provisioning(text) from public, anon, authenticated;
grant execute on function public.billing_claim_provisioning(text) to service_role;

-- ── Verify (run after applying) ─────────────────────────────────────────────
-- select relrowsecurity from pg_class where relname in
--   ('billing_subscriptions','billing_webhook_events');            -- t, t
-- select count(*) from pg_policies where tablename in
--   ('billing_subscriptions','billing_webhook_events');            -- 0 (deny-all)
-- As an authenticated user through PostgREST:
--   select * from billing_subscriptions;                           -- permission denied
