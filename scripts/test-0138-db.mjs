// 0138: Paddle billing. The two billing tables are service-role only, the
// provisioning claim is won by exactly one caller, and the environment a
// subscription pays for behaves like any other licence: the buyer gets in only
// through their email-bound invitation, one seat means one person, and access
// stops when the licence does.
// Runs every migration in PGlite. Run: node scripts/test-0138-db.mjs
import { randomUUID } from "node:crypto";
import { freshDb, asUser } from "./lib/pgliteHarness.mjs";

let pass = 0, fail = 0;
const check = (name, cond, extra = "") => { cond ? pass++ : fail++; console.log(`  ${cond ? "PASS" : "FAIL"} ${name}${extra ? `  (${extra})` : ""}`); };
const errOf = async fn => { try { await fn(); return null; } catch (e) { return String(e.message); } };
const { db, q, one } = await freshDb();

const SUB = "sub_01h04vsc0qhwtsbsxh3422wjs4";
const CTM = "ctm_01grnn4zta5a1mf02jjze7y2ys";

// ── Tables are deny-all for clients ─────────────────────────────────────────
const rls = await q(`select relname, relrowsecurity from pg_class where relname in ('billing_subscriptions','billing_webhook_events') order by relname`);
check("RLS is enabled on both billing tables", rls.rows.length === 2 && rls.rows.every(r => r.relrowsecurity));
const pol = await one(`select count(*)::int as n from pg_policies where tablename in ('billing_subscriptions','billing_webhook_events')`);
check("no policies (deny-all: service role only)", pol.n === 0);

await q(`insert into public.billing_subscriptions (paddle_subscription_id, paddle_customer_id, status, quantity, last_event_at) values ($1,$2,'active',1, now())`, [SUB, CTM]);
await q(`insert into public.billing_webhook_events (event_id, event_type, occurred_at) values ('evt_01gks14ge726w50ch2tmaw2a1x','subscription.created', now())`);
const someone = randomUUID();
for (const [label, sql] of [
  ["read subscriptions", `select * from public.billing_subscriptions`],
  ["read webhook events", `select * from public.billing_webhook_events`],
  ["insert a subscription", `insert into public.billing_subscriptions (paddle_subscription_id, paddle_customer_id, status) values ('sub_forged','ctm_forged','active')`],
  ["mark themselves active", `update public.billing_subscriptions set status = 'active'`],
  ["call the provisioning claim", `select public.billing_claim_provisioning('${SUB}')`],
]) {
  const e = await errOf(() => asUser(db, someone, () => db.query(sql)));
  check(`a signed-in client cannot ${label}`, e !== null && /permission denied/i.test(e), e ?? "no error");
}
const dup = await errOf(() => q(`insert into public.billing_webhook_events (event_id, event_type) values ('evt_01gks14ge726w50ch2tmaw2a1x','subscription.created')`));
check("the same event id cannot be recorded twice", dup !== null && /duplicate key/i.test(dup), dup ?? "");
const badQty = await errOf(() => q(`insert into public.billing_subscriptions (paddle_subscription_id, paddle_customer_id, status, quantity) values ('sub_qty','ctm_x','active',0)`));
check("a subscription cannot have zero seats", badQty !== null, badQty ?? "");

// ── The provisioning claim ──────────────────────────────────────────────────
const claim = async () => (await one(`select public.billing_claim_provisioning($1) as won`, [SUB])).won;
check("the first claim wins", (await claim()) === true);
check("a second claim right after loses", (await claim()) === false);
await q(`update public.billing_subscriptions set provisioning_started_at = now() - interval '3 minutes' where paddle_subscription_id = $1`, [SUB]);
check("an abandoned claim (older than 2 minutes) can be taken again", (await claim()) === true);
check("a claim for an unknown subscription is false", (await one(`select public.billing_claim_provisioning('sub_nope') as won`)).won === false);

// ── What provisioning creates, and how the buyer gets in ────────────────────
const superId = randomUUID();
const rootOrg = "d0d0d0d0-0000-4000-8000-000000000000";
await q(`insert into public.org_codes (org_id, code, expires_at) values ($1,'ROOT0138', now() + interval '1 day')`, [rootOrg]);
await q(`insert into auth.users (id,email,raw_user_meta_data) values ($1,'owner@hts.test',$2)`, [superId, JSON.stringify({ org_code: "ROOT0138" })]);
await q(`update public.profiles set is_platform_admin = true where id = $1`, [superId]);

const org = randomUUID();
const periodEnd = `now() + interval '30 days'`;
await q(`insert into public.organizations (id,name,slug,seat_limit,status,starts_at,expires_at,contract) values ($1,'Personal environment (buyer@example.com)','sub-01h04vsc0qhwtsbsxh3422wjs4',1,'active',now(), ${periodEnd} + interval '3 days', '{"plan":"pro-monthly","seats_purchased":1}')`, [org]);
await q(`insert into public.org_members (org_id,user_id,role,status) values ($1,$2,'org_admin','active')`, [org, superId]);
await q(`insert into public.invitations (org_id,email,role,token,expires_at) values ($1,'buyer@example.com','student','tok-buyer', now() + interval '14 days')`, [org]);
await q(`update public.billing_subscriptions set org_id = $1, customer_email = 'buyer@example.com' where paddle_subscription_id = $2`, [org, SUB]);
check("once linked to an organization, the claim can no longer be won", (await claim()) === false);

const stranger = await errOf(() => q(`insert into auth.users (id,email,raw_user_meta_data) values ($1,'someone.else@example.com',$2)`, [randomUUID(), JSON.stringify({ invitation_token: "tok-buyer" })]));
check("the invitation only works for the address that paid", stranger !== null && /invitation_email_mismatch/.test(stranger), stranger ?? "signup succeeded");

const buyer = randomUUID();
const signup = await errOf(() => q(`insert into auth.users (id,email,raw_user_meta_data) values ($1,'Buyer@Example.com',$2)`, [buyer, JSON.stringify({ invitation_token: "tok-buyer" })]));
check("the buyer signs up with their invitation (the super-admin's membership uses no seat)", signup === null, signup ?? "");
const member = await one(`select role, status from public.org_members where org_id = $1 and user_id = $2`, [org, buyer]);
check("…and lands in their own environment as a student", member?.role === "student" && member?.status === "active");
check("the single seat is now used", (await one(`select public.org_seats_used($1) as n`, [org])).n === 1);

await q(`insert into public.invitations (org_id,email,role,token,expires_at) values ($1,'friend@example.com','student','tok-friend', now() + interval '14 days')`, [org]);
const second = await errOf(() => q(`insert into auth.users (id,email,raw_user_meta_data) values ($1,'friend@example.com',$2)`, [randomUUID(), JSON.stringify({ invitation_token: "tok-friend" })]));
check("one seat means one person", second !== null && /seat_limit_reached/.test(second), second ?? "second signup succeeded");

// ── The licence gate follows what the webhook writes ────────────────────────
const claimOf = async () => (await one(`select public.custom_access_token_hook($1::jsonb) as e`, [JSON.stringify({ user_id: buyer, claims: {} })])).e.claims;
let c = await claimOf();
check("paid: the buyer's token says the environment is active", c.org_id === org && c.org_active === true, JSON.stringify(c));

await q(`update public.organizations set expires_at = now() - interval '1 minute' where id = $1`, [org]);
c = await claimOf();
check("grace window over without a payment: locked at once (before the nightly sweep)", c.org_active === false);
await q(`select public.expire_due_orgs()`);
check("…and the nightly sweep marks it expired", (await one(`select status from public.organizations where id = $1`, [org])).status === "expired");

await q(`update public.organizations set status = 'active', expires_at = ${periodEnd} + interval '3 days' where id = $1`, [org]);
c = await claimOf();
check("renewal (webhook sets active + a new expiry): open again, progress untouched", c.org_active === true
  && (await one(`select count(*)::int as n from public.user_progress where user_id = $1`, [buyer])).n === 1);

await q(`update public.organizations set status = 'suspended' where id = $1`, [org]);
check("paused subscription: suspended → locked", (await claimOf()).org_active === false);
await q(`update public.organizations set status = 'expired', expires_at = now() where id = $1`, [org]);
check("cancelled subscription: expired → locked", (await claimOf()).org_active === false);

// An environment nobody ever joined, removed by the super-admin: the billing
// record survives it, so the payment history is never lost with the tenant.
const empty = randomUUID();
await q(`insert into public.organizations (id,name,slug,seat_limit,status,starts_at) values ($1,'Never joined','sub-neverjoined',1,'active',now())`, [empty]);
await q(`insert into public.billing_subscriptions (paddle_subscription_id, paddle_customer_id, status, org_id) values ('sub_neverjoined','ctm_other','canceled',$1)`, [empty]);
await q(`delete from public.organizations where id = $1`, [empty]);
const orphan = await one(`select org_id from public.billing_subscriptions where paddle_subscription_id = 'sub_neverjoined'`);
check("deleting an environment keeps its billing record (org_id → null)", orphan && orphan.org_id === null);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
