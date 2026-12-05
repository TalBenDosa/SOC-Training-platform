/**
 * The webhook is the one public door into billing: nothing may be read from a
 * request, written, or provisioned before its Paddle signature checks out.
 */
import { describe, it, expect, vi, beforeEach } from "vitest";
import { createHmac } from "node:crypto";

const SECRET = "pdl_ntfset_test_secret_value_0123456789";
const st = {
  secret: SECRET as string | null,
  writes: [] as { table: string; op: string; row: Record<string, unknown> }[],
  insertError: null as null | { code: string; message: string },
  priorProcessed: null as string | null,
  synced: [] as unknown[],
  syncResult: { result: "provisioned", orgId: "org1", welcome: { email: "buyer@example.com", token: "tok 1", hasAccount: false } } as Record<string, unknown>,
  syncThrows: null as Error | null,
  afterTasks: [] as (() => Promise<void>)[],
  emails: [] as { to: string; html: string; text: string }[],
};

vi.mock("next/server", async orig => ({ ...(await orig<typeof import("next/server")>()), after: (fn: () => Promise<void>) => { st.afterTasks.push(fn); } }));
vi.mock("@/lib/billing/paddleServer", () => ({ paddleWebhookSecret: () => st.secret, PaddleConfigError: class extends Error {} }));
vi.mock("@/lib/billing/subscriptionSync", () => ({
  INVITE_DAYS: 14,
  syncSubscription: vi.fn(async (_admin: unknown, snap: unknown) => { if (st.syncThrows) throw st.syncThrows; st.synced.push(snap); return st.syncResult; }),
}));
vi.mock("@/lib/email/sendEmail", () => ({ sendEmail: vi.fn(async (m: { to: string; html: string; text: string }) => { st.emails.push(m); return { ok: true }; }) }));
vi.mock("@/lib/supabase/admin", () => ({
  getSupabaseAdminClient: () => ({
    from: (table: string) => {
      const b: Record<string, unknown> = {};
      b.insert = async (row: Record<string, unknown>) => { st.writes.push({ table, op: "insert", row }); return { error: st.insertError }; };
      b.update = (row: Record<string, unknown>) => { st.writes.push({ table, op: "update", row }); return { eq: async () => ({ error: null }) }; };
      b.select = () => ({ eq: () => ({ maybeSingle: async () => ({ data: { processed_at: st.priorProcessed }, error: null }) }) });
      return b;
    },
  }),
}));

const { POST } = await import("./route");

const SUB_EVENT = {
  event_id: "evt_01gks14ge726w50ch2tmaw2a1x", event_type: "subscription.created", occurred_at: "2026-12-05T10:00:00Z",
  data: {
    id: "sub_01h04vsc0qhwtsbsxh3422wjs4", status: "active", customer_id: "ctm_01grnn4zta5a1mf02jjze7y2ys", currency_code: "USD",
    current_billing_period: { ends_at: "2027-01-05T10:00:00Z" }, billing_cycle: { interval: "month" },
    items: [{ quantity: 1, price: { id: "pri_01gsz8z1q1n00f12qt82y31smh", product_id: "pro_01gsz97mq9pa4fkyy0wqenepkz" } }],
  },
};
function request(body: unknown, opts: { secret?: string; ts?: number; signature?: string | null } = {}) {
  const raw = typeof body === "string" ? body : JSON.stringify(body);
  const ts = opts.ts ?? Math.floor(Date.now() / 1000);
  const h1 = createHmac("sha256", opts.secret ?? SECRET).update(`${ts}:${raw}`).digest("hex");
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (opts.signature !== null) headers["paddle-signature"] = opts.signature ?? `ts=${ts};h1=${h1}`;
  return new Request("https://www.hackthesoc.app/api/billing/paddle/webhook", { method: "POST", headers, body: raw });
}

beforeEach(() => {
  Object.assign(st, { secret: SECRET, writes: [], insertError: null, priorProcessed: null, synced: [], syncThrows: null, afterTasks: [], emails: [] });
  vi.spyOn(console, "warn").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
});

describe("POST /api/billing/paddle/webhook", () => {
  it.each([
    ["no signature header", { signature: null }],
    ["a signature made with the wrong secret", { secret: "not-the-secret-not-the-secret" }],
    ["a valid signature replayed ten minutes later", { ts: Math.floor(Date.now() / 1000) - 600 }],
    ["a malformed header", { signature: "ts=1;h1=nope" }],
  ])("refuses %s — and touches nothing", async (_n, opts) => {
    const res = await POST(request(SUB_EVENT, opts));
    expect(res.status).toBe(401);
    expect(st.writes).toEqual([]);
    expect(st.synced).toEqual([]);
  });

  it("a forged body under a genuine signature is refused", async () => {
    const good = request(SUB_EVENT);
    const forged = new Request(good.url, {
      method: "POST", headers: good.headers,
      body: JSON.stringify({ ...SUB_EVENT, data: { ...SUB_EVENT.data, items: [{ quantity: 500, price: SUB_EVENT.data.items[0].price }] } }),
    });
    expect((await POST(forged)).status).toBe(401);
    expect(st.synced).toEqual([]);
  });

  it("answers 503 when billing isn't configured, before reading anything", async () => {
    st.secret = null;
    expect((await POST(request(SUB_EVENT))).status).toBe(503);
    expect(st.writes).toEqual([]);
  });

  it("a signed subscription event is recorded, applied, marked done, and the welcome email goes out after the response", async () => {
    const res = await POST(request(SUB_EVENT));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, result: "provisioned" });
    expect(st.writes[0]).toMatchObject({ table: "billing_webhook_events", op: "insert", row: { event_id: SUB_EVENT.event_id, event_type: "subscription.created" } });
    expect(st.synced).toHaveLength(1);
    expect(st.synced[0]).toMatchObject({ subscriptionId: SUB_EVENT.data.id, status: "active", quantity: 1 });
    expect(st.writes.at(-1)).toMatchObject({ op: "update" });
    expect(st.writes.at(-1)!.row.processed_at).toBeTruthy();

    expect(st.emails).toEqual([]);            // not before the response
    await Promise.all(st.afterTasks.map(t => t()));
    expect(st.emails).toHaveLength(1);
    expect(st.emails[0].to).toBe("buyer@example.com");
    // The link is built on the site's own origin and the token is URL-encoded.
    expect(st.emails[0].text).toContain("https://www.hackthesoc.app/join?token=tok%201");
  });

  it("an event already handled is acknowledged without being applied again", async () => {
    st.insertError = { code: "23505", message: "duplicate key" };
    st.priorProcessed = "2026-12-05T10:00:01Z";
    const res = await POST(request(SUB_EVENT));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, duplicate: true });
    expect(st.synced).toEqual([]);
  });

  it("an event whose first handling never finished is handled again on redelivery", async () => {
    st.insertError = { code: "23505", message: "duplicate key" };
    st.priorProcessed = null;
    expect((await POST(request(SUB_EVENT))).status).toBe(200);
    expect(st.synced).toHaveLength(1);
  });

  it("a failure is a 500 (so Paddle redelivers) and the event is NOT marked done", async () => {
    st.syncThrows = new Error("[billing] create organization failed: connection reset");
    const res = await POST(request(SUB_EVENT));
    expect(res.status).toBe(500);
    expect(JSON.stringify(await res.json())).not.toContain("connection reset");   // no internals in the answer
    expect(st.writes.some(w => w.op === "update")).toBe(false);
  });

  it("other signed event types are acknowledged and ignored", async () => {
    const res = await POST(request({ ...SUB_EVENT, event_type: "transaction.completed" }));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, ignored: "transaction.completed" });
    expect(st.synced).toEqual([]);
  });

  it("signed but not a notification → 400", async () => {
    expect((await POST(request("{\"hello\":1}"))).status).toBe(400);
    expect((await POST(request("not json at all"))).status).toBe(400);
  });
});
