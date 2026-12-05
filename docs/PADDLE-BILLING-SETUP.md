# Paddle billing — how it works and how to switch it on

Self-serve subscriptions for individuals, through Paddle (merchant of record).
Code: `src/lib/billing/`, `src/app/api/billing/`, `src/app/pricing/`,
`src/components/billing/`. Database: `supabase/migrations/0138_paddle_billing.sql`.

Billing is **off until it is configured**. With none of the `PADDLE_*`
variables set, `/pricing` is a 404, the webhook answers 503, and nothing else in
the platform behaves differently. Merging this code changes nothing by itself.

## The model

Decided 2026-12-05: **one private environment per subscription.**

1. A visitor subscribes on `/pricing` (Paddle overlay checkout).
2. Paddle sends a signed notification to `/api/billing/paddle/webhook`.
3. The webhook creates an organization with as many seats as were bought
   (Pro = 1) and emails the buyer an invitation bound to the address they paid
   with. They register through the normal `/join?token=…` door.
4. From then on Paddle only moves that organization's licence:

| Paddle says | Organization becomes | The customer sees |
|---|---|---|
| `active` / `trialing` (first payment, each renewal) | `active`, `expires_at` = end of paid period + 3 days | The platform |
| `past_due` (renewal failed, Paddle is retrying) | unchanged — the existing expiry is the deadline | The platform until the 3 grace days run out, then "access paused" with an **Update payment method** button |
| `paused` | `suspended` | "Access paused" |
| `canceled` (takes effect at period end) | `expired` | "Access paused" with **Subscribe again** |
| Cancellation *requested* | unchanged until the period ends | Account page: "Cancelled. Access continues until …" |

Nothing new gates access. It is the same `status` / `expires_at` licence check
colleges already go through (access-token hook → middleware → `/license`).

Subscribing again with the same email re-opens the **same** environment, with
progress intact. A customer manages their card, invoices and cancellation in
Paddle's customer portal, opened from **Account → Subscription**.

Not sold here: colleges and teams. Those stay on quotes and the super-admin
console, and billing events never touch their organizations.

## Switching it on

Do the whole list in **sandbox** first, then repeat it in live.

### 1. Database (once)

Run `supabase/migrations/0138_paddle_billing.sql` in the Supabase SQL editor.
It only adds two tables and one function; no existing table changes.

### 2. Paddle dashboard

| What | Where | Notes |
|---|---|---|
| Product **Pro** | Catalog → Products | Tax category: *Software as a service (SaaS)* |
| Two prices on it | on the product | Monthly (every 1 month) and yearly (every 1 year), quantity min 1 / max 1 |
| Default payment link | Checkout → Checkout settings | `https://www.hackthesoc.app/pricing` |
| Client-side token | Developer tools → Authentication | Public. `test_…` in sandbox, `live_…` in live |
| API key | Developer tools → Authentication | Permissions: **customer: read** and **customer portal session: write**. Nothing else |
| Notification destination | Developer tools → Notifications | URL `https://www.hackthesoc.app/api/billing/paddle/webhook`, type *webhook*, events: all `subscription.*` |

Copy the destination's **secret key** after saving it.

### 3. Vercel environment variables

| Variable | Value |
|---|---|
| `NEXT_PUBLIC_PADDLE_ENV` | `sandbox` or `production` |
| `NEXT_PUBLIC_PADDLE_CLIENT_TOKEN` | the client-side token |
| `NEXT_PUBLIC_PADDLE_PRICE_PRO_MONTHLY` | `pri_…` of the monthly price |
| `NEXT_PUBLIC_PADDLE_PRICE_PRO_YEARLY` | `pri_…` of the yearly price |
| `PADDLE_API_KEY` | the API key (**Sensitive**) |
| `PADDLE_WEBHOOK_SECRET` | the destination's secret (**Sensitive**) |

All six must come from the same Paddle environment. A token or key from the
other one is refused and billing stays off, rather than failing for a customer.
Billing also relies on variables the platform already uses:
`SUPABASE_SERVICE_ROLE_KEY` (the webhook writes with it) and `RESEND_API_KEY`
(the invitation email).

To try sandbox without exposing it to visitors, set the sandbox values on the
Vercel **Preview** environment only and point the sandbox notification
destination at that preview deployment's URL.

Redeploy after changing them (`NEXT_PUBLIC_*` values are compiled in).

### 4. Test in sandbox

Card `4242 4242 4242 4242`, any future expiry, CVC `100`.

- [ ] `/pricing` shows both plans with prices and the checkout opens.
- [ ] After paying: the "Payment received" panel, then the invitation email.
- [ ] Super-admin console lists a new *Personal environment (email)* with 1 seat.
- [ ] The link registers the buyer; a different email is refused.
- [ ] **Account → Subscription → Manage subscription** opens Paddle's portal.
- [ ] Cancel in the portal → Account shows "access continues until …".
- [ ] Paddle → Notifications shows every delivery answered `200`.

The browser console on `/pricing` must show no Content-Security-Policy
violations. The policy for that page allows exactly the Paddle hosts the
checkout uses (`src/lib/security/csp.ts`); if Paddle adds one, it is reported
there and needs adding.

### 5. Going live

Paddle will not take real payments until the account is verified: business and
identity details, payout details, and **domain approval**. For the domain
review Paddle expects the site to show the product, the price, and published
**terms of service, privacy policy and refund policy**. `/privacy` exists; the
terms and the refund policy do not yet.

Then repeat steps 2–3 with live values and `NEXT_PUBLIC_PADDLE_ENV=production`,
and add a link to `/pricing` from the landing page (there is none yet, on
purpose).

## Operations

- **A customer paid but got no email.** The invitation exists regardless of the
  email. Super-admin console → the organization → Invitations → resend. Logged
  as `[billing/webhook] CRITICAL: welcome email not sent`.
- **Invitation expired** (14 days). Same place: issue a new one to that address.
- **Renewal just happened but the customer is still locked out.** The licence
  is read from their session token, which refreshes within the hour. Signing
  out and in again applies it at once.
- **Refunds** are made in the Paddle dashboard. A refund alone does not end the
  subscription; cancel it there too if access should stop.
- **Changing a price.** Edit it in Paddle; `/pricing` reads prices live. A new
  price *id* needs the environment variable updated.
- **Audit trail.** `audit_log` actions `billing.org_provisioned`,
  `billing.org_reopened`, `billing.org_expired`, `billing.org_suspended`.
- **Removing a customer's environment** keeps the `billing_subscriptions` row
  (its `org_id` becomes null), so the payment record outlives the tenant.

## Security notes

- The webhook is the only public billing endpoint. It is authenticated by the
  `Paddle-Signature` HMAC over the raw body, with a 5-minute replay window;
  nothing is parsed or written before that passes.
- Access is granted only by the webhook. The checkout's "payment received"
  panel is a message and changes no state; nothing the browser sends is trusted.
- The buyer's address is read from Paddle's API by customer id, never from the
  browser, and the invitation only works for that address.
- Both billing tables are RLS deny-all (service role only).
- The portal link is minted per click for the person who bought the
  subscription only, and is never stored or logged.
- No card data reaches this application: Paddle.js and the checkout iframe
  handle it.

## Tests

- `npx vitest run src/lib/billing src/app/api/billing` — signature, event
  rules, the webhook route, and the whole subscription lifecycle against the
  real schema (every migration, in PGlite).
- `node scripts/test-0138-db.mjs` — table lockdown, the provisioning claim, and
  the invitation / seat / licence behaviour at the database level.
