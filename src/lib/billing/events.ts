/**
 * Paddle notification → the few facts this platform acts on. Pure (no I/O), so
 * the rules that decide who has access are unit-tested on their own.
 *
 * Only subscription.* events are used. A subscription notification carries the
 * whole subscription, so every one of them is handled the same way — "make our
 * row and the organization match this" — whichever event name it arrived under.
 */

export type PaddleSubscriptionStatus = "active" | "trialing" | "past_due" | "paused" | "canceled";

export interface SubscriptionSnapshot {
  eventId: string;
  eventType: string;
  occurredAt: string;
  subscriptionId: string;
  customerId: string;
  status: PaddleSubscriptionStatus;
  priceId: string | null;
  productId: string | null;
  quantity: number;
  interval: string | null;
  currencyCode: string | null;
  periodEndsAt: string | null;
  scheduledCancelAt: string | null;
  canceledAt: string | null;
}

const STATUSES = new Set<string>(["active", "trialing", "past_due", "paused", "canceled"]);

function isoOrNull(v: unknown): string | null {
  if (typeof v !== "string" || !v) return null;
  const t = Date.parse(v);
  return Number.isNaN(t) ? null : new Date(t).toISOString();
}

function obj(v: unknown): Record<string, unknown> {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

export interface ParsedEvent {
  eventId: string;
  eventType: string;
  occurredAt: string | null;
  /** Present for subscription.* events with a well-formed payload. */
  subscription: SubscriptionSnapshot | null;
}

/** Null when the body is not a Paddle notification at all. */
export function parsePaddleEvent(body: unknown): ParsedEvent | null {
  const root = obj(body);
  const eventId = typeof root.event_id === "string" ? root.event_id : "";
  const eventType = typeof root.event_type === "string" ? root.event_type : "";
  if (!/^evt_[a-z0-9]{10,40}$/.test(eventId) || !/^[a-z_]+\.[a-z_]+$/.test(eventType)) return null;
  const occurredAt = isoOrNull(root.occurred_at);

  let subscription: SubscriptionSnapshot | null = null;
  if (eventType.startsWith("subscription.") && occurredAt) {
    const d = obj(root.data);
    const subscriptionId = typeof d.id === "string" ? d.id : "";
    const customerId = typeof d.customer_id === "string" ? d.customer_id : "";
    const status = typeof d.status === "string" ? d.status : "";
    if (/^sub_[a-z0-9]{26}$/.test(subscriptionId) && /^ctm_[a-z0-9]{26}$/.test(customerId) && STATUSES.has(status)) {
      // The plan is the first recurring item. This product sells one price per
      // subscription; add-ons would need a rule for which item grants access.
      const items = Array.isArray(d.items) ? d.items : [];
      const first = obj(items[0]);
      const price = obj(first.price);
      const quantity = Number(first.quantity);
      const scheduled = obj(d.scheduled_change);
      subscription = {
        eventId, eventType, occurredAt, subscriptionId, customerId,
        status: status as PaddleSubscriptionStatus,
        priceId: typeof price.id === "string" ? price.id : null,
        productId: typeof price.product_id === "string" ? price.product_id : null,
        quantity: Number.isInteger(quantity) && quantity > 0 ? Math.min(quantity, 10_000) : 1,
        interval: typeof obj(d.billing_cycle).interval === "string" ? String(obj(d.billing_cycle).interval) : null,
        currencyCode: typeof d.currency_code === "string" ? d.currency_code.slice(0, 8) : null,
        periodEndsAt: isoOrNull(obj(d.current_billing_period).ends_at),
        scheduledCancelAt: scheduled.action === "cancel" ? isoOrNull(scheduled.effective_at) : null,
        canceledAt: isoOrNull(d.canceled_at),
      };
    }
  }
  return { eventId, eventType, occurredAt, subscription };
}

/** Does this subscription status entitle the customer to an environment at all? */
export function isEntitled(status: PaddleSubscriptionStatus): boolean {
  // past_due stays entitled: Paddle is retrying the card. Access then runs out
  // on its own at the end of the grace window unless a payment lands.
  return status === "active" || status === "trialing" || status === "past_due";
}

/**
 * Days of access kept after the paid period ends. Covers the gap between the
 * period ending and the renewal notification arriving, and gives a customer
 * whose card failed a few days of Paddle's retries before the environment locks.
 */
export const GRACE_DAYS = 3;

export type OrgAccessChange =
  /** Paid: active until the end of the period (+ grace), with this many seats. */
  | { kind: "activate"; expiresAt: string | null; seatLimit: number }
  /** Payment failing: change nothing — the current expiry is the deadline. */
  | { kind: "keep" }
  | { kind: "suspend" }
  | { kind: "expire"; at: string };

export function accessChangeFor(s: Pick<SubscriptionSnapshot, "status" | "periodEndsAt" | "quantity" | "canceledAt">, now = new Date()): OrgAccessChange {
  switch (s.status) {
    case "active":
    case "trialing": {
      const end = s.periodEndsAt ? Date.parse(s.periodEndsAt) : NaN;
      return {
        kind: "activate",
        expiresAt: Number.isNaN(end) ? null : new Date(end + GRACE_DAYS * 86_400_000).toISOString(),
        seatLimit: s.quantity,
      };
    }
    case "past_due":
      // Paddle has already moved current_billing_period forward to the unpaid
      // period, so extending to its end would give that period away for free.
      return { kind: "keep" };
    case "paused":
      return { kind: "suspend" };
    case "canceled":
      return { kind: "expire", at: now.toISOString() };
  }
}

/** The organization slug for a subscription — deterministic, so a retried
 *  provisioning finds the organization it already created instead of making another. */
export function orgSlugFor(subscriptionId: string): string {
  return `sub-${subscriptionId.replace(/^sub_/, "")}`.slice(0, 40);
}
