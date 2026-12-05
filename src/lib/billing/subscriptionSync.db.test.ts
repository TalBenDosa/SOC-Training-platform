// @vitest-environment node
/**
 * syncSubscription against the REAL schema: every migration applied to an
 * in-memory Postgres (PGlite), driven through a small stand-in for the
 * service-role Supabase client. This is the part of billing that decides who
 * gets an environment and when it locks, so it is tested on the actual tables,
 * triggers and functions rather than on mocks of them.
 */
import { describe, it, expect, beforeAll, vi } from "vitest";
import { randomUUID } from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import { freshDb } from "../../../scripts/lib/pgliteHarness.mjs";
import { GRACE_DAYS, type SubscriptionSnapshot } from "./events";

vi.mock("@/lib/audit/logAudit", () => ({ logAudit: vi.fn(async () => {}) }));
const { syncSubscription } = await import("./subscriptionSync");

type Row = Record<string, unknown>;
type Res = { data: unknown; error: { message: string; code?: string } | null };
interface Db { query(sql: string, params?: unknown[]): Promise<{ rows: Row[] }> }

/** The subset of the supabase-js query builder that src/lib/billing uses, as SQL. */
function pgAdmin(db: Db): SupabaseClient {
  const out = (v: unknown): unknown => v instanceof Date ? v.toISOString() : v;
  const clean = (r: Row): Row => Object.fromEntries(Object.entries(r).map(([k, v]) => [k, out(v)]));
  const inp = (v: unknown): unknown => v !== null && typeof v === "object" && !(v instanceof Date) ? JSON.stringify(v) : v;

  class Q implements PromiseLike<Res> {
    private op: "select" | "insert" | "update" | "upsert" = "select";
    private cols = "*"; private returning: string | null = null;
    private where: string[] = []; private params: unknown[] = [];
    private tail = ""; private payload: Row[] = []; private conflict = "";
    constructor(private table: string) {}
    private p(v: unknown) { this.params.push(inp(v)); return `$${this.params.length}`; }
    select(c = "*") { if (this.op === "select") this.cols = c; else this.returning = c; return this; }
    insert(row: Row | Row[]) { this.op = "insert"; this.payload = Array.isArray(row) ? row : [row]; return this; }
    upsert(row: Row | Row[], o: { onConflict: string }) { this.op = "upsert"; this.payload = Array.isArray(row) ? row : [row]; this.conflict = o.onConflict; return this; }
    update(row: Row) { this.op = "update"; this.payload = [row]; return this; }
    eq(c: string, v: unknown) { this.where.push(`${c} = ${this.p(v)}`); return this; }
    neq(c: string, v: unknown) { this.where.push(`${c} <> ${this.p(v)}`); return this; }
    gt(c: string, v: unknown) { this.where.push(`${c} > ${this.p(v)}`); return this; }
    in(c: string, v: unknown[]) { this.where.push(`${c} in (${v.map(x => this.p(x)).join(",")})`); return this; }
    is(c: string, v: null) { expect(v).toBeNull(); this.where.push(`${c} is null`); return this; }
    not(c: string, op: string, v: null) { expect([op, v]).toEqual(["is", null]); this.where.push(`${c} is not null`); return this; }
    or(expr: string) {
      // The one shape billing uses: col.is.null,col.lte."<iso timestamp>"
      const m = /^(\w+)\.is\.null,(\w+)\.lte\."([^"]+)"$/.exec(expr);
      if (!m) throw new Error(`pgAdmin: unsupported or(): ${expr}`);
      this.where.push(`(${m[1]} is null or ${m[2]} <= ${this.p(m[3])})`); return this;
    }
    order(c: string, o: { ascending: boolean }) { this.tail += ` order by ${c} ${o.ascending ? "asc" : "desc"}`; return this; }
    limit(n: number) { this.tail += ` limit ${n}`; return this; }
    private async run(): Promise<{ rows: Row[]; error: Res["error"] }> {
      const w = this.where.length ? ` where ${this.where.join(" and ")}` : "";
      let sql: string;
      if (this.op === "select") sql = `select ${this.cols} from public.${this.table}${w}${this.tail}`;
      else if (this.op === "update") {
        // SET placeholders are numbered after the WHERE ones already collected.
        const set = Object.entries(this.payload[0]).map(([k, v]) => `${k} = ${this.p(v)}`).join(", ");
        sql = `update public.${this.table} set ${set}${w}${this.returning ? ` returning ${this.returning}` : ""}`;
      } else {
        const keys = Object.keys(this.payload[0]);
        const values = this.payload.map(r => `(${keys.map(k => this.p(r[k])).join(",")})`).join(",");
        const onConflict = this.op === "upsert"
          ? ` on conflict (${this.conflict}) do update set ${keys.map(k => `${k} = excluded.${k}`).join(", ")}` : "";
        sql = `insert into public.${this.table} (${keys.join(",")}) values ${values}${onConflict}${this.returning ? ` returning ${this.returning}` : ""}`;
      }
      try { return { rows: (await db.query(sql, this.params)).rows.map(clean), error: null }; }
      catch (e) { const err = e as { message: string; code?: string }; return { rows: [], error: { message: err.message, code: err.code } }; }
    }
    async maybeSingle(): Promise<Res> { const r = await this.run(); return { data: r.rows[0] ?? null, error: r.error }; }
    async single(): Promise<Res> {
      const r = await this.run();
      return r.error ? { data: null, error: r.error } : r.rows[0] ? { data: r.rows[0], error: null } : { data: null, error: { message: "no rows", code: "PGRST116" } };
    }
    then<A = Res, B = never>(ok?: ((v: Res) => A | PromiseLike<A>) | null, bad?: ((e: unknown) => B | PromiseLike<B>) | null): PromiseLike<A | B> {
      return this.run().then(r => ({ data: r.error ? null : r.rows, error: r.error })).then(ok, bad);
    }
  }
  return {
    from: (t: string) => new Q(t),
    rpc: async (fn: string, args: Row): Promise<Res> => {
      const keys = Object.keys(args);
      try {
        const r = await db.query(`select public.${fn}(${keys.map((k, i) => `${k} => $${i + 1}`).join(", ")}) as r`, keys.map(k => args[k]));
        return { data: out(r.rows[0]?.r) ?? null, error: null };
      } catch (e) { return { data: null, error: { message: (e as Error).message } }; }
    },
  } as unknown as SupabaseClient;
}

const DAY = 86_400_000;
const PRICE = "pri_01gsz8z1q1n00f12qt82y31smh";
const ALLOWED = new Set([PRICE]);
const T0 = Date.parse("2026-12-05T10:00:00.000Z");
const iso = (ms: number) => new Date(ms).toISOString();
const id = (prefix: string) => `${prefix}_${randomUUID().replace(/-/g, "").slice(0, 26)}`;

let db: Db;
let admin: SupabaseClient;
let superAdmin: string;
const one = async (sql: string, p: unknown[] = []) => (await db.query(sql, p)).rows[0];
const count = async (sql: string, p: unknown[] = []) => Number((await one(sql, p)).n);

function snap(over: Partial<SubscriptionSnapshot> & { at?: number } = {}): SubscriptionSnapshot {
  const { at = T0, ...rest } = over;
  return {
    eventId: id("evt"), eventType: "subscription.created", occurredAt: iso(at),
    subscriptionId: "sub_unset", customerId: "ctm_unset", status: "active",
    priceId: PRICE, productId: "pro_01gsz97mq9pa4fkyy0wqenepkz", quantity: 1, interval: "month",
    currencyCode: "USD", periodEndsAt: iso(T0 + 30 * DAY), scheduledCancelAt: null, canceledAt: null,
    ...rest,
  };
}
function customer(email: string) {
  const customerId = id("ctm");
  const getCustomer = vi.fn(async (cid: string) => ({ id: cid, email, name: "Dana Analyst" }));
  return { customerId, deps: { getCustomer, allowedPrices: ALLOWED, now: new Date(T0) } };
}
const orgOf = (subscriptionId: string) => one(
  `select o.id, o.status, o.seat_limit, o.expires_at, o.slug, o.name from public.billing_subscriptions b join public.organizations o on o.id = b.org_id where b.paddle_subscription_id = $1`, [subscriptionId]);

beforeAll(async () => {
  ({ db } = await freshDb());
  admin = pgAdmin(db);
  // The platform owner: a member of every environment, using no seat (0080).
  superAdmin = randomUUID();
  await db.query(`insert into public.org_codes (org_id, code, expires_at) values ('d0d0d0d0-0000-4000-8000-000000000000','ROOTSYNC', now() + interval '1 day')`);
  await db.query(`insert into auth.users (id,email,raw_user_meta_data) values ($1,'owner@hts.test','{"org_code":"ROOTSYNC"}')`, [superAdmin]);
  await db.query(`update public.profiles set is_platform_admin = true where id = $1`, [superAdmin]);
}, 120_000);

describe("a new subscription", () => {
  it("creates a private one-seat environment and an invitation bound to the paying address", async () => {
    const c = customer("dana@example.com");
    const sub = id("sub");
    const r = await syncSubscription(admin, snap({ subscriptionId: sub, customerId: c.customerId }), c.deps);

    expect(r.result).toBe("provisioned");
    expect(r.welcome).toMatchObject({ email: "dana@example.com", hasAccount: false });
    const org = await orgOf(sub);
    expect(org).toMatchObject({ status: "active", seat_limit: 1, slug: `sub-${sub.slice(4)}` });
    expect((org.expires_at as Date).toISOString()).toBe(iso(T0 + 30 * DAY + GRACE_DAYS * DAY));
    const inv = await one(`select email, role, token, expires_at from public.invitations where org_id = $1`, [org.id]);
    expect(inv).toMatchObject({ email: "dana@example.com", role: "student", token: r.welcome!.token });
    expect(await count(`select count(*) n from public.org_members where org_id = $1 and user_id = $2 and role = 'org_admin'`, [org.id, superAdmin])).toBe(1);

    // …and that invitation really is the way in, through the real signup trigger.
    const buyer = randomUUID();
    await db.query(`insert into auth.users (id,email,raw_user_meta_data) values ($1,'dana@example.com',$2)`, [buyer, JSON.stringify({ invitation_token: inv.token })]);
    expect(await count(`select count(*) n from public.org_members where org_id = $1 and user_id = $2 and role = 'student' and status = 'active'`, [org.id, buyer])).toBe(1);
  });

  it("the burst of notifications Paddle sends for one checkout makes exactly one environment", async () => {
    const c = customer("burst@example.com");
    const sub = id("sub");
    const base = { subscriptionId: sub, customerId: c.customerId };
    const results = await Promise.all([
      syncSubscription(admin, snap({ ...base, eventType: "subscription.created", at: T0 }), c.deps),
      syncSubscription(admin, snap({ ...base, eventType: "subscription.activated", at: T0 + 400 }), c.deps),
      syncSubscription(admin, snap({ ...base, eventType: "subscription.updated", at: T0 + 800 }), c.deps),
    ]);
    expect(results.filter(r => r.result === "provisioned")).toHaveLength(1);
    expect(results.filter(r => r.welcome)).toHaveLength(1);
    expect(await count(`select count(*) n from public.organizations where slug = $1`, [`sub-${sub.slice(4)}`])).toBe(1);
    const org = await orgOf(sub);
    expect(await count(`select count(*) n from public.invitations where org_id = $1`, [org.id])).toBe(1);
    expect(c.deps.getCustomer).toHaveBeenCalledTimes(1);

    // A redelivery later changes nothing.
    const again = await syncSubscription(admin, snap({ ...base, eventType: "subscription.activated", at: T0 + 400 }), c.deps);
    expect(again.result).toBe("stale");
    expect(await count(`select count(*) n from public.invitations where org_id = $1`, [org.id])).toBe(1);
  });

  it("a subscription to something this site doesn't sell creates nothing", async () => {
    const c = customer("other-product@example.com");
    const sub = id("sub");
    const r = await syncSubscription(admin, snap({ subscriptionId: sub, customerId: c.customerId, priceId: "pri_01zzzzzzzzzzzzzzzzzzzzzzzz" }), c.deps);
    expect(r).toEqual({ result: "ignored_unknown_price", orgId: null });
    expect(await count(`select count(*) n from public.billing_subscriptions where paddle_subscription_id = $1`, [sub])).toBe(0);
    expect(c.deps.getCustomer).not.toHaveBeenCalled();
  });

  it("someone who already has an account is told to sign in, not to create one", async () => {
    await db.query(`insert into public.org_codes (org_id, code, expires_at) values ('d0d0d0d0-0000-4000-8000-000000000000','ROOTEXIST', now() + interval '1 day') on conflict do nothing`);
    await db.query(`insert into auth.users (id,email,raw_user_meta_data) values ($1,'existing@example.com','{"org_code":"ROOTEXIST"}')`, [randomUUID()]);
    const c = customer("existing@example.com");
    const r = await syncSubscription(admin, snap({ subscriptionId: id("sub"), customerId: c.customerId }), c.deps);
    expect(r.welcome).toMatchObject({ email: "existing@example.com", hasAccount: true });
  });

  it("a failed attempt is finished by the retry, without a second environment", async () => {
    const c = customer("retry@example.com");
    const sub = id("sub");
    const s = snap({ subscriptionId: sub, customerId: c.customerId });
    const down = { ...c.deps, getCustomer: vi.fn(async () => { throw new Error("Paddle API timed out"); }) };
    await expect(syncSubscription(admin, s, down)).rejects.toThrow(/timed out/);
    expect(await orgOf(sub)).toBeUndefined();

    // Paddle redelivers at once: the first attempt's claim is still held, so nothing is made twice.
    expect((await syncSubscription(admin, s, c.deps)).result).toBe("synced");
    expect(await orgOf(sub)).toBeUndefined();

    // Later redelivery, with the claim abandoned AND the organization already
    // half-made by the attempt that died (created, never linked).
    await db.query(`update public.billing_subscriptions set provisioning_started_at = now() - interval '3 minutes' where paddle_subscription_id = $1`, [sub]);
    await db.query(`insert into public.organizations (name, slug, seat_limit, status, starts_at) values ('half made', $1, 1, 'active', now())`, [`sub-${sub.slice(4)}`]);
    const r = await syncSubscription(admin, s, c.deps);
    expect(r.result).toBe("provisioned");
    expect(await count(`select count(*) n from public.organizations where slug = $1`, [`sub-${sub.slice(4)}`])).toBe(1);
    expect((await orgOf(sub)).name).toBe("half made");
    expect(r.welcome?.email).toBe("retry@example.com");
  });
});

describe("the life of a subscription", () => {
  const c = customer("life@example.com");
  const sub = id("sub");
  const base = { subscriptionId: sub, customerId: c.customerId };
  let orgId: string;
  let buyer: string;

  it("starts", async () => {
    const r = await syncSubscription(admin, snap(base), c.deps);
    orgId = r.orgId!;
    buyer = randomUUID();
    await db.query(`insert into auth.users (id,email,raw_user_meta_data) values ($1,'life@example.com',$2)`, [buyer, JSON.stringify({ invitation_token: r.welcome!.token })]);
  });

  it("a renewal moves the expiry to the end of the new period", async () => {
    const r = await syncSubscription(admin, snap({ ...base, eventType: "subscription.updated", at: T0 + 30 * DAY, periodEndsAt: iso(T0 + 60 * DAY) }), c.deps);
    expect(r).toMatchObject({ result: "synced", orgId });
    expect(((await orgOf(sub)).expires_at as Date).toISOString()).toBe(iso(T0 + 60 * DAY + GRACE_DAYS * DAY));
  });

  it("a notification that arrives late does not undo a newer one", async () => {
    const r = await syncSubscription(admin, snap({ ...base, eventType: "subscription.updated", at: T0 + 10 * DAY, periodEndsAt: iso(T0 + 30 * DAY) }), c.deps);
    expect(r.result).toBe("stale");
    expect(((await orgOf(sub)).expires_at as Date).toISOString()).toBe(iso(T0 + 60 * DAY + GRACE_DAYS * DAY));
  });

  it("a failed renewal does not extend access", async () => {
    await syncSubscription(admin, snap({ ...base, eventType: "subscription.past_due", status: "past_due", at: T0 + 60 * DAY, periodEndsAt: iso(T0 + 90 * DAY) }), c.deps);
    const org = await orgOf(sub);
    expect(org.status).toBe("active");
    expect((org.expires_at as Date).toISOString()).toBe(iso(T0 + 60 * DAY + GRACE_DAYS * DAY));
    expect((await one(`select status from public.billing_subscriptions where paddle_subscription_id = $1`, [sub])).status).toBe("past_due");
  });

  it("the payment going through afterwards restores the full period", async () => {
    await syncSubscription(admin, snap({ ...base, eventType: "subscription.updated", status: "active", at: T0 + 61 * DAY, periodEndsAt: iso(T0 + 90 * DAY) }), c.deps);
    expect(((await orgOf(sub)).expires_at as Date).toISOString()).toBe(iso(T0 + 90 * DAY + GRACE_DAYS * DAY));
  });

  it("asking to cancel keeps access until the period ends", async () => {
    await syncSubscription(admin, snap({ ...base, eventType: "subscription.updated", at: T0 + 62 * DAY, periodEndsAt: iso(T0 + 90 * DAY), scheduledCancelAt: iso(T0 + 90 * DAY) }), c.deps);
    expect((await orgOf(sub)).status).toBe("active");
    expect(((await one(`select scheduled_cancel_at from public.billing_subscriptions where paddle_subscription_id = $1`, [sub])).scheduled_cancel_at as Date).toISOString()).toBe(iso(T0 + 90 * DAY));
  });

  it("the cancellation taking effect locks the environment", async () => {
    const at = T0 + 90 * DAY;
    await syncSubscription(admin, snap({ ...base, eventType: "subscription.canceled", status: "canceled", at, canceledAt: iso(at) }), { ...c.deps, now: new Date(at) });
    const org = await orgOf(sub);
    expect(org.status).toBe("expired");
    expect((org.expires_at as Date).toISOString()).toBe(iso(at));
    const claims = (await one(`select public.custom_access_token_hook($1::jsonb) as e`, [JSON.stringify({ user_id: buyer, claims: {} })])).e as { claims: { org_active: boolean } };
    expect(claims.claims.org_active).toBe(false);
  });

  it("subscribing again re-opens the SAME environment — progress and membership intact, no new invitation", async () => {
    const sub2 = id("sub");
    const at = T0 + 100 * DAY;
    const r = await syncSubscription(admin, snap({ subscriptionId: sub2, customerId: c.customerId, at, periodEndsAt: iso(at + 365 * DAY), interval: "year" }), { ...c.deps, now: new Date(at) });
    expect(r).toMatchObject({ result: "provisioned", orgId });
    expect(r.welcome).toBeUndefined();
    const org = await orgOf(sub2);
    expect(org).toMatchObject({ id: orgId, status: "active" });
    expect((org.expires_at as Date).toISOString()).toBe(iso(at + 365 * DAY + GRACE_DAYS * DAY));
    expect(await count(`select count(*) n from public.org_members where org_id = $1 and user_id = $2 and status = 'active'`, [orgId, buyer])).toBe(1);

    // A late "canceled" for the OLD subscription must not lock what they now pay for.
    await syncSubscription(admin, snap({ ...base, eventType: "subscription.canceled", status: "canceled", at: at + DAY, canceledAt: iso(T0 + 90 * DAY) }), { ...c.deps, now: new Date(at + DAY) });
    expect((await orgOf(sub2)).status).toBe("active");

    // Pausing the new one suspends it; resuming re-opens it.
    await syncSubscription(admin, snap({ subscriptionId: sub2, customerId: c.customerId, eventType: "subscription.paused", status: "paused", at: at + 2 * DAY }), c.deps);
    expect((await orgOf(sub2)).status).toBe("suspended");
    await syncSubscription(admin, snap({ subscriptionId: sub2, customerId: c.customerId, eventType: "subscription.resumed", status: "active", at: at + 3 * DAY, periodEndsAt: iso(at + 365 * DAY) }), c.deps);
    expect((await orgOf(sub2)).status).toBe("active");
  });
});

describe("it only ever touches environments it created", () => {
  it("a college's organization is never changed by a billing event", async () => {
    const college = randomUUID();
    await db.query(`insert into public.organizations (id,name,slug,seat_limit,status,starts_at,expires_at) values ($1,'Sapir College','sapir-billing-test',200,'active',now(), now() + interval '300 days')`, [college]);
    const before = await one(`select status, seat_limit, expires_at from public.organizations where id = $1`, [college]);
    const c = customer("unrelated@example.com");
    const sub = id("sub");
    await syncSubscription(admin, snap({ subscriptionId: sub, customerId: c.customerId }), c.deps);
    await syncSubscription(admin, snap({ subscriptionId: sub, customerId: c.customerId, eventType: "subscription.canceled", status: "canceled", at: T0 + DAY, canceledAt: iso(T0 + DAY) }), c.deps);
    expect(await one(`select status, seat_limit, expires_at from public.organizations where id = $1`, [college])).toEqual(before);
    expect((await orgOf(sub)).id).not.toBe(college);
  });
});
