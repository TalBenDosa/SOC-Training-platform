/**
 * Lecture sign-up: a valid sign-up is stored once per email and answered with the WhatsApp group invite, which is
 * what the page turns into the "Join the WhatsApp group" button. No invite without a stored sign-up.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { NextRequest } from "next/server";

vi.mock("server-only", () => ({}));
vi.mock("@/lib/security/rateLimit", () => ({ checkRateLimit: vi.fn(async () => ({ ok: true, retryAfter: 0 })) }));
const db = { rows: [] as Record<string, unknown>[], conflict: "", error: null as { code: string; message: string } | null };
vi.mock("@/lib/supabase/admin", () => ({
  getSupabaseAdminClient: () => ({
    from: () => ({
      upsert: async (row: Record<string, unknown>, opts: { onConflict: string }) => {
        if (!db.error) { db.rows.push(row); db.conflict = opts.onConflict; }
        return { error: db.error };
      },
    }),
  }),
}));

const { POST } = await import("./route");
const INVITE = "https://chat.whatsapp.com/TestInvite123";
const call = async (body: unknown) => {
  const res = await POST(new NextRequest("https://www.hackthesoc.app/api/lectures/signup", { method: "POST", body: JSON.stringify(body), headers: { "content-type": "application/json" } }));
  return { status: res.status, json: await res.json() as { ok: boolean; whatsapp?: string | null; field?: string } };
};
const good = { email: "Dana@Example.com", role: "SOC analyst", employed: true, company: "Acme" };

beforeEach(() => { db.rows = []; db.conflict = ""; db.error = null; vi.stubEnv("LECTURES_WHATSAPP_URL", INVITE); });
afterEach(() => { vi.unstubAllEnvs(); });

describe("POST /api/lectures/signup", () => {
  it("stores the sign-up and answers with the WhatsApp invite", async () => {
    const r = await call(good);
    expect(r).toEqual({ status: 200, json: { ok: true, whatsapp: INVITE } });
    expect(db.rows).toEqual([expect.objectContaining({ email: "dana@example.com", role: "SOC analyst", company: "Acme" })]);
    expect(db.conflict).toBe("email");
  });

  it("stores no company for someone who does not work at one", async () => {
    await call({ ...good, employed: false });
    expect(db.rows[0].company).toBe(null);
  });

  it("refuses an invalid sign-up without storing or handing out the invite", async () => {
    const r = await call({ ...good, company: "" });
    expect(r.status).toBe(400);
    expect(r.json).toMatchObject({ ok: false, field: "company" });
    expect(r.json.whatsapp).toBeUndefined();
    expect(db.rows).toHaveLength(0);
  });

  it("gives no invite when the sign-up could not be saved", async () => {
    db.error = { code: "x", message: "down" };
    const r = await call(good);
    expect(r.status).toBe(502);
    expect(r.json.whatsapp).toBeUndefined();
  });

  it("is closed (503) while the invite is not configured", async () => {
    vi.stubEnv("LECTURES_WHATSAPP_URL", "");
    expect((await call(good)).status).toBe(503);
    expect(db.rows).toHaveLength(0);
  });

  it("answers a bot as if it worked, but stores nothing and gives no invite", async () => {
    const r = await call({ ...good, website: "spam" });
    expect(r.json).toEqual({ ok: true, whatsapp: null });
    expect(db.rows).toHaveLength(0);
  });
});
