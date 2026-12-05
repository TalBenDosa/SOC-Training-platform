import { describe, it, expect } from "vitest";
import { accessChangeFor, isEntitled, orgSlugFor, parsePaddleEvent, GRACE_DAYS } from "./events";
import { parsePaddlePublicConfig, planForPrice, sellablePriceIds } from "./publicConfig";

const SUB = "sub_01h04vsc0qhwtsbsxh3422wjs4";
const CTM = "ctm_01grnn4zta5a1mf02jjze7y2ys";
const PRICE = "pri_01gsz8z1q1n00f12qt82y31smh";

function notification(overrides: Record<string, unknown> = {}, data: Record<string, unknown> = {}) {
  return {
    event_id: "evt_01gks14ge726w50ch2tmaw2a1x",
    event_type: "subscription.created",
    occurred_at: "2026-12-05T10:00:00.52Z",
    notification_id: "ntf_01ghbkd0frb9k95cnhwd1bxpvk",
    data: {
      id: SUB, status: "active", customer_id: CTM, currency_code: "USD",
      canceled_at: null,
      current_billing_period: { starts_at: "2026-12-05T10:00:00Z", ends_at: "2027-01-05T10:00:00Z" },
      billing_cycle: { interval: "month", frequency: 1 },
      scheduled_change: null,
      items: [{ status: "active", quantity: 1, price: { id: PRICE, product_id: "pro_01gsz97mq9pa4fkyy0wqenepkz" } }],
      ...data,
    },
    ...overrides,
  };
}

describe("parsePaddleEvent", () => {
  it("reads a subscription notification", () => {
    const e = parsePaddleEvent(notification());
    expect(e?.eventType).toBe("subscription.created");
    expect(e?.subscription).toMatchObject({
      subscriptionId: SUB, customerId: CTM, status: "active", priceId: PRICE, quantity: 1,
      interval: "month", currencyCode: "USD", periodEndsAt: "2027-01-05T10:00:00.000Z",
      scheduledCancelAt: null, canceledAt: null,
    });
  });

  it("picks up a cancellation scheduled for the end of the period", () => {
    const e = parsePaddleEvent(notification({ event_type: "subscription.updated" }, {
      scheduled_change: { action: "cancel", effective_at: "2027-01-05T10:00:00Z", resume_at: null },
    }));
    expect(e?.subscription?.status).toBe("active");
    expect(e?.subscription?.scheduledCancelAt).toBe("2027-01-05T10:00:00.000Z");
  });

  it("a scheduled pause is not a scheduled cancellation", () => {
    const e = parsePaddleEvent(notification({}, { scheduled_change: { action: "pause", effective_at: "2027-01-05T10:00:00Z" } }));
    expect(e?.subscription?.scheduledCancelAt).toBeNull();
  });

  it("acknowledges other event types without a subscription to act on", () => {
    const e = parsePaddleEvent(notification({ event_type: "transaction.completed" }));
    expect(e).not.toBeNull();
    expect(e?.subscription).toBeNull();
  });

  it.each([
    ["not an object", "hello"],
    ["no event id", { event_type: "subscription.created" }],
    ["malformed event id", notification({ event_id: "1; drop table" })],
    ["malformed event type", notification({ event_type: "subscription created" })],
  ])("rejects %s", (_n, body) => {
    expect(parsePaddleEvent(body)).toBeNull();
  });

  it.each([
    ["an unknown status", { status: "comped" }],
    ["a malformed subscription id", { id: "sub_../../x" }],
    ["a malformed customer id", { customer_id: "someone@example.com" }],
  ])("never acts on a subscription payload with %s", (_n, data) => {
    expect(parsePaddleEvent(notification({}, data))?.subscription).toBeNull();
  });

  it("a nonsense quantity can't mint seats", () => {
    for (const quantity of [0, -5, 1.5, "lots", null]) {
      const e = parsePaddleEvent(notification({}, { items: [{ quantity, price: { id: PRICE } }] }));
      expect(e?.subscription?.quantity).toBe(1);
    }
  });
});

describe("who has access", () => {
  const now = new Date("2026-12-05T12:00:00Z");
  const base = { periodEndsAt: "2027-01-05T10:00:00.000Z", quantity: 1, canceledAt: null };

  it("a paid subscription is active until the end of the period plus the grace window", () => {
    const c = accessChangeFor({ ...base, status: "active" }, now);
    expect(c).toEqual({ kind: "activate", seatLimit: 1, expiresAt: new Date(Date.parse(base.periodEndsAt) + GRACE_DAYS * 86_400_000).toISOString() });
    expect(accessChangeFor({ ...base, status: "trialing" }, now).kind).toBe("activate");
  });

  it("a failed renewal does NOT extend access — the existing expiry stays the deadline", () => {
    // Paddle has already rolled current_billing_period into the unpaid period.
    expect(accessChangeFor({ ...base, status: "past_due", periodEndsAt: "2027-02-05T10:00:00.000Z" }, now)).toEqual({ kind: "keep" });
  });

  it("paused suspends and cancelled expires now", () => {
    expect(accessChangeFor({ ...base, status: "paused" }, now)).toEqual({ kind: "suspend" });
    expect(accessChangeFor({ ...base, status: "canceled", canceledAt: now.toISOString() }, now)).toEqual({ kind: "expire", at: now.toISOString() });
  });

  it("only paid-or-retrying statuses get an environment at all", () => {
    expect(["active", "trialing", "past_due"].every(s => isEntitled(s as never))).toBe(true);
    expect(["paused", "canceled"].some(s => isEntitled(s as never))).toBe(false);
  });

  it("the seat limit follows the quantity bought", () => {
    expect(accessChangeFor({ ...base, status: "active", quantity: 5 }, now)).toMatchObject({ seatLimit: 5 });
  });

  it("the organization slug is stable for a subscription (a retried provisioning finds it)", () => {
    expect(orgSlugFor(SUB)).toBe("sub-01h04vsc0qhwtsbsxh3422wjs4");
    expect(orgSlugFor(SUB)).toMatch(/^[a-z0-9-]{1,40}$/);
  });
});

describe("public Paddle config", () => {
  const ok = { environment: "sandbox", clientToken: "test_7d279f61a3499fed520f7cd8c08", priceProMonthly: PRICE, priceProYearly: "pri_01gsz8x8sawmvhz1pv30nge1ke" };

  it("is off when nothing is set", () => {
    expect(parsePaddlePublicConfig({})).toBeNull();
    expect(sellablePriceIds(null).size).toBe(0);
  });

  it("reads a complete sandbox configuration", () => {
    const c = parsePaddlePublicConfig(ok);
    expect(c?.environment).toBe("sandbox");
    expect(c?.plans.map(p => p.key)).toEqual(["pro-monthly", "pro-yearly"]);
    expect(sellablePriceIds(c)).toEqual(new Set([ok.priceProMonthly, ok.priceProYearly]));
    expect(planForPrice(PRICE, c)?.interval).toBe("month");
    expect(planForPrice("pri_somethingelse00000000000000", c)).toBeNull();
  });

  it("defaults to sandbox, never to live, when the environment is missing or misspelt", () => {
    expect(parsePaddlePublicConfig({ ...ok, environment: undefined })?.environment).toBe("sandbox");
    expect(parsePaddlePublicConfig({ ...ok, environment: "prod" })?.environment).toBe("sandbox");
  });

  it("refuses a token from the other environment", () => {
    expect(parsePaddlePublicConfig({ ...ok, environment: "production" })).toBeNull();
    expect(parsePaddlePublicConfig({ ...ok, clientToken: "live_7d279f61a3499fed520f7cd8c08" })).toBeNull();
    expect(parsePaddlePublicConfig({ ...ok, environment: "production", clientToken: "live_7d279f61a3499fed520f7cd8c08" })?.environment).toBe("production");
  });

  it("works with one plan, and is off with none or with a malformed price id", () => {
    expect(parsePaddlePublicConfig({ ...ok, priceProYearly: "" })?.plans).toHaveLength(1);
    expect(parsePaddlePublicConfig({ ...ok, priceProMonthly: "", priceProYearly: undefined })).toBeNull();
    expect(parsePaddlePublicConfig({ ...ok, priceProMonthly: "19.00", priceProYearly: "" })).toBeNull();
  });
});
