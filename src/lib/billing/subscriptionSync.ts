import "server-only";
/**
 * Apply one Paddle subscription notification to this platform.
 *
 * The model (migration 0138): a subscription pays for ONE private environment
 * (an `organizations` row) with as many seats as it bought. Paddle never grants
 * or removes access directly — it moves that organization's `status`,
 * `expires_at` and `seat_limit`, and the licence gate that already exists
 * (access-token hook → middleware → /license) does the rest. The buyer enters
 * the same way everyone does: an invitation bound to their email (0026/0029).
 *
 * Safe to run more than once and in any order:
 *   - an event older than the newest one applied does not overwrite it;
 *   - provisioning is claimed atomically, so the burst of notifications a new
 *     subscription produces creates exactly one environment;
 *   - a provisioning attempt that died half-way is completed by the retry
 *     (deterministic slug → the organization is found, not duplicated).
 *
 * Throws on a failure that a retry can fix; the webhook route turns that into a
 * 500 and Paddle redelivers.
 */
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAudit } from "@/lib/audit/logAudit";
import { accessChangeFor, isEntitled, orgSlugFor, type SubscriptionSnapshot } from "./events";
import { planForPrice, sellablePriceIds } from "./publicConfig";
import { getPaddleCustomer, type PaddleCustomer } from "./paddleServer";

/** How long the emailed invitation stays valid. */
export const INVITE_DAYS = 14;

export interface SyncOutcome {
  result: "ignored_unknown_price" | "stale" | "synced" | "provisioned";
  orgId: string | null;
  /** Set when a welcome email should be sent (the caller sends it after responding). */
  welcome?: { email: string; token: string; hasAccount: boolean };
}

interface SubscriptionRow {
  paddle_subscription_id: string;
  paddle_customer_id: string;
  customer_email: string | null;
  org_id: string | null;
  status: string;
  last_event_at: string | null;
}

const ROW_COLUMNS = "paddle_subscription_id, paddle_customer_id, customer_email, org_id, status, last_event_at";

function fail(step: string, error: { message?: string } | null): never {
  throw new Error(`[billing] ${step} failed: ${error?.message ?? "unknown error"}`);
}

export async function syncSubscription(
  admin: SupabaseClient,
  snap: SubscriptionSnapshot,
  deps: { getCustomer?: (id: string) => Promise<PaddleCustomer>; allowedPrices?: Set<string>; now?: Date } = {},
): Promise<SyncOutcome> {
  const allowed = deps.allowedPrices ?? sellablePriceIds();
  const now = deps.now ?? new Date();

  const fields = {
    paddle_customer_id: snap.customerId,
    status: snap.status,
    price_id: snap.priceId,
    product_id: snap.productId,
    quantity: snap.quantity,
    billing_interval: snap.interval,
    currency_code: snap.currencyCode,
    current_period_ends_at: snap.periodEndsAt,
    scheduled_cancel_at: snap.scheduledCancelAt,
    canceled_at: snap.canceledAt,
    last_event_at: snap.occurredAt,
    updated_at: now.toISOString(),
  };

  // ── 1. Our row for this subscription ───────────────────────────────────────
  let { data: row, error: readErr } = await admin.from("billing_subscriptions")
    .select(ROW_COLUMNS).eq("paddle_subscription_id", snap.subscriptionId).maybeSingle<SubscriptionRow>();
  if (readErr) fail("read subscription", readErr);

  let stale = false;
  let inserted = false;
  if (!row) {
    // A subscription for something this site does not sell (another product in
    // the same Paddle account, a test price) must never mint an environment.
    if (!snap.priceId || !allowed.has(snap.priceId)) {
      console.warn(`[billing] ${snap.eventType} for ${snap.subscriptionId}: price ${snap.priceId ?? "(none)"} is not a configured plan — ignored.`);
      return { result: "ignored_unknown_price", orgId: null };
    }
    const { error: insErr } = await admin.from("billing_subscriptions")
      .insert({ paddle_subscription_id: snap.subscriptionId, ...fields });
    // 23505: a concurrent notification inserted it first. That one may be OLDER
    // than this one, so this event still has to be applied on top (below).
    if (insErr && insErr.code !== "23505") fail("insert subscription", insErr);
    inserted = !insErr;
    ({ data: row, error: readErr } = await admin.from("billing_subscriptions")
      .select(ROW_COLUMNS).eq("paddle_subscription_id", snap.subscriptionId).maybeSingle<SubscriptionRow>());
    if (readErr || !row) fail("re-read subscription", readErr);
  }
  if (!inserted) {
    if (row!.last_event_at && Date.parse(row!.last_event_at) > Date.parse(snap.occurredAt)) {
      stale = true;   // a newer event was already applied — do not go backwards
    } else {
      // Guarded by last_event_at in the WHERE too, so two notifications racing
      // here cannot leave the older one on top.
      const { data: updated, error: updErr } = await admin.from("billing_subscriptions").update(fields)
        .eq("paddle_subscription_id", snap.subscriptionId)
        .or(`last_event_at.is.null,last_event_at.lte."${snap.occurredAt}"`)
        .select("paddle_subscription_id");
      if (updErr) fail("update subscription", updErr);
      if (!updated?.length) stale = true;   // a newer one landed between the read and the write
    }
  }
  const current = row!;

  // ── 2. First time we see it paid → create (or re-open) the environment ─────
  if (!current.org_id && !stale && isEntitled(snap.status)) {
    const { data: claimed, error: claimErr } = await admin.rpc("billing_claim_provisioning", { p_subscription: snap.subscriptionId });
    if (claimErr) fail("claim provisioning", claimErr);
    if (claimed === true) {
      const provisioned = await provision(admin, snap, deps.getCustomer ?? getPaddleCustomer, now);
      return { result: "provisioned", orgId: provisioned.orgId, welcome: provisioned.welcome };
    }
    // Another request is provisioning right now; it applies the access itself.
    return { result: "synced", orgId: null };
  }

  // ── 3. Keep the environment's licence in step with the subscription ────────
  if (current.org_id && !stale) await applyAccess(admin, current.org_id, snap, now);
  return { result: stale ? "stale" : "synced", orgId: current.org_id };
}

/** Move the organization's licence to match the subscription. */
async function applyAccess(admin: SupabaseClient, orgId: string, snap: SubscriptionSnapshot, now: Date): Promise<void> {
  const change = accessChangeFor(snap, now);
  if (change.kind === "keep") return;

  if (change.kind === "activate") {
    const { error } = await admin.from("organizations")
      .update({ status: "active", expires_at: change.expiresAt, seat_limit: change.seatLimit }).eq("id", orgId);
    if (error) fail("activate organization", error);
    return;
  }

  // Taking access away. A customer who cancelled and subscribed again is given
  // their old environment back under the NEW subscription, so a late
  // "canceled" for the old one must not lock them out of what they now pay for.
  const { data: others, error: othersErr } = await admin.from("billing_subscriptions")
    .select("paddle_subscription_id").eq("org_id", orgId)
    .neq("paddle_subscription_id", snap.subscriptionId)
    .in("status", ["active", "trialing", "past_due"]).limit(1);
  if (othersErr) fail("check other subscriptions", othersErr);
  if (others && others.length > 0) return;

  const patch = change.kind === "suspend"
    ? { status: "suspended" }
    : { status: "expired", expires_at: change.at };
  const { error } = await admin.from("organizations").update(patch).eq("id", orgId);
  if (error) fail(`${change.kind} organization`, error);
  await logAudit({
    actorId: null, action: `billing.org_${change.kind === "suspend" ? "suspended" : "expired"}`,
    targetTable: "organizations", targetId: orgId, metadata: { subscription: snap.subscriptionId, status: snap.status },
  });
}

async function provision(
  admin: SupabaseClient, snap: SubscriptionSnapshot,
  getCustomer: (id: string) => Promise<PaddleCustomer>, now: Date,
): Promise<{ orgId: string; welcome?: SyncOutcome["welcome"] }> {
  // The notification names the customer only by id; the invitation needs the
  // address they paid with. Asked of Paddle directly — never taken from
  // anything the browser sent.
  const customer = await getCustomer(snap.customerId);
  const change = accessChangeFor(snap, now);
  const licence = change.kind === "activate"
    ? { status: "active", expires_at: change.expiresAt, seat_limit: change.seatLimit }
    // past_due on first sight (rare): open it for the grace window only.
    : { status: "active", expires_at: new Date(now.getTime() + 3 * 86_400_000).toISOString(), seat_limit: snap.quantity };

  // ── The environment: the customer's previous one if they had one ──────────
  let orgId: string | null = null;
  const { data: earlier, error: earlierErr } = await admin.from("billing_subscriptions")
    .select("org_id").eq("paddle_customer_id", snap.customerId).not("org_id", "is", null)
    .order("created_at", { ascending: false }).limit(1);
  if (earlierErr) fail("look up earlier subscription", earlierErr);
  const earlierOrg = earlier?.[0]?.org_id as string | undefined;
  if (earlierOrg) {
    const { data: reopened, error } = await admin.from("organizations").update(licence).eq("id", earlierOrg).select("id");
    if (error) fail("re-open organization", error);
    if (reopened?.length) orgId = earlierOrg;   // (deleted meanwhile → make a new one)
  }

  let created = false;
  if (!orgId) {
    const plan = planForPrice(snap.priceId);
    const slug = orgSlugFor(snap.subscriptionId);
    const { data: org, error } = await admin.from("organizations").insert({
      name: `Personal environment (${customer.email})`.slice(0, 120),
      slug, starts_at: now.toISOString(), ...licence,
      contract: {
        plan: plan?.key ?? "pro", seats_purchased: snap.quantity,
        ...(snap.currencyCode ? { currency: snap.currencyCode } : {}),
        notes: `Self-serve via Paddle. Subscription ${snap.subscriptionId}.`,
      },
    }).select("id").single();
    if (error?.code === "23505") {
      // An earlier attempt created it and died before linking it — reuse it.
      const { data: existing, error: findErr } = await admin.from("organizations").select("id").eq("slug", slug).maybeSingle();
      if (findErr || !existing) fail("find organization by slug", findErr);
      orgId = existing!.id as string;
    } else if (error || !org) {
      fail("create organization", error);
    } else {
      orgId = org.id as string;
      created = true;
    }
  }
  const org = orgId!;

  // The platform super-admin is present in every environment (same rule as the
  // console's own "create organization"); those memberships use no seat (0080).
  if (created) {
    const { data: supers } = await admin.from("profiles").select("id").eq("is_platform_admin", true);
    if (supers?.length) {
      const { error } = await admin.from("org_members").upsert(
        supers.map(s => ({ org_id: org, user_id: s.id, role: "org_admin", status: "active" })),
        { onConflict: "org_id,user_id" });
      if (error) console.error("[billing] super-admin enrol failed (non-fatal):", error.message);
    }
  }

  // ── The way in: an invitation bound to the paying address ─────────────────
  let welcome: SyncOutcome["welcome"];
  const { data: userId, error: userErr } = await admin.rpc("find_user_id_by_email", { p_email: customer.email });
  if (userErr) fail("look up account", userErr);
  let alreadyMember = false;
  if (userId) {
    const { data: member, error } = await admin.from("org_members")
      .select("status").eq("org_id", org).eq("user_id", userId).maybeSingle();
    if (error) fail("read membership", error);
    alreadyMember = member?.status === "active";
  }
  if (!alreadyMember) {
    const { data: open, error: openErr } = await admin.from("invitations")
      .select("token").eq("org_id", org).eq("email", customer.email).eq("role", "student")
      .is("accepted_at", null).gt("expires_at", now.toISOString()).limit(1);
    if (openErr) fail("read invitation", openErr);
    let token = open?.[0]?.token as string | undefined;
    if (!token) {
      token = crypto.randomUUID();
      const { error } = await admin.from("invitations").insert({
        org_id: org, email: customer.email, role: "student", token,
        expires_at: new Date(now.getTime() + INVITE_DAYS * 86_400_000).toISOString(),
      });
      if (error) fail("create invitation", error);
    }
    welcome = { email: customer.email, token, hasAccount: Boolean(userId) };
  }

  // Link last: until this is written the claim can be retried, and every step
  // above finds what an earlier attempt already made.
  const { error: linkErr } = await admin.from("billing_subscriptions")
    .update({ org_id: org, customer_email: customer.email, updated_at: now.toISOString() })
    .eq("paddle_subscription_id", snap.subscriptionId);
  if (linkErr) fail("link organization", linkErr);

  // A newer notification may have landed while this one was provisioning: it
  // updated the row but had no organization to act on yet. Apply it now, so the
  // licence reflects the newest state rather than the one that won the claim.
  const { data: latest, error: latestErr } = await admin.from("billing_subscriptions")
    .select("status, quantity, current_period_ends_at, canceled_at, last_event_at")
    .eq("paddle_subscription_id", snap.subscriptionId).maybeSingle();
  if (latestErr) fail("re-read after provisioning", latestErr);
  if (latest?.last_event_at && Date.parse(latest.last_event_at) > Date.parse(snap.occurredAt)) {
    await applyAccess(admin, org, {
      ...snap,
      status: latest.status as SubscriptionSnapshot["status"],
      quantity: Number(latest.quantity) || snap.quantity,
      periodEndsAt: (latest.current_period_ends_at as string | null) ?? null,
      canceledAt: (latest.canceled_at as string | null) ?? null,
    }, now);
  }

  await logAudit({
    actorId: null, action: created ? "billing.org_provisioned" : "billing.org_reopened",
    targetTable: "organizations", targetId: org,
    metadata: { subscription: snap.subscriptionId, plan: planForPrice(snap.priceId)?.key ?? null, seats: snap.quantity, invited: Boolean(welcome) },
  });
  return { orgId: org, welcome };
}
