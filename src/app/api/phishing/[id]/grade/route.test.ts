// W2-6: XP for a phishing case is credited from the first graded attempt, on the server.
// The route grades for everyone; it credits XP only for a signed-in learner and only through
// record_phishing_attempt (migration 0156). Release review: the plan gate applies here too (M-1),
// and a signed-in attempt that cannot be recorded gets 503 and no debrief (M-2).
import { describe, it, expect, vi, beforeEach } from "vitest";

vi.mock("server-only", () => ({}));
const st: { user: { id: string; orgId: string | null; isPlatformAdmin?: boolean } | null; rpc: { data: unknown; error: { message: string; code?: string } | null }; calls: unknown[]; phishingOn: boolean } = {
  user: null, rpc: { data: null, error: null }, calls: [], phishingOn: true,
};
vi.mock("@/lib/auth/apiGuard", () => ({ getAuthedUser: async () => st.user }));
vi.mock("@/lib/brand/server", () => ({ featuresForOrg: async () => ({ phishing: st.phishingOn }) }));
vi.mock("@/lib/supabase/admin", () => ({
  getSupabaseAdminClient: () => ({ rpc: async (name: string, args: unknown) => { st.calls.push({ name, args }); return st.rpc; } }),
}));
const { POST } = await import("./route");
const post = (id: string, body: unknown) => POST(new Request(`https://x/api/phishing/${id}/grade`, { method: "POST", body: JSON.stringify(body) }), { params: Promise.resolve({ id }) });
const blank = { verdict: "malicious", flags: [], actions: [] };

beforeEach(() => { st.user = null; st.rpc = { data: null, error: null }; st.calls = []; st.phishingOn = true; });

describe("POST /api/phishing/[id]/grade", () => {
  it("grades a guest, with no XP and no database call", async () => {
    const r = await (await post("mailbox-storage-notice", blank)).json();
    expect(typeof r.score).toBe("number");
    expect(r.xp).toBeNull();
    expect(st.calls).toHaveLength(0);
  });
  it("credits the first attempt through record_phishing_attempt with the server's score", async () => {
    st.user = { id: "u1", orgId: null };
    st.rpc = { data: [{ first_attempt: true, xp_earned: 12, attempts: 1, total_xp: 112 }], error: null };
    const res = await post("mailbox-storage-notice", blank);
    const r = await res.json();
    expect(st.calls).toHaveLength(1);
    const call = st.calls[0] as { name: string; args: { p_score: number; p_xp: number; p_case: string } };
    expect(call.name).toBe("record_phishing_attempt");
    expect(call.args.p_case).toBe("mailbox-storage-notice");
    expect(call.args.p_score).toBe(r.score);
    expect(r.xp).toEqual({ earned: 12, firstAttempt: true, total: 112 });
  });
  it("a later attempt earns nothing", async () => {
    st.user = { id: "u1", orgId: null };
    st.rpc = { data: [{ first_attempt: false, xp_earned: 12, attempts: 2, total_xp: 112 }], error: null };
    const r = await (await post("mailbox-storage-notice", blank)).json();
    expect(r.xp).toEqual({ earned: 0, firstAttempt: false, total: 112 });
  });
  it("a signed-in attempt that cannot be recorded gets 503 and no debrief (M-2)", async () => {
    st.user = { id: "u1", orgId: null };
    st.rpc = { data: null, error: { message: "Could not find the function public.record_phishing_attempt", code: "PGRST202" } };
    const res = await post("mailbox-storage-notice", blank);
    expect(res.status).toBe(503);
    const body = await res.json();
    expect(body.score).toBeUndefined();
    expect(JSON.stringify(body)).not.toMatch(/indicator|debrief|verdict/i);
  });
  it("refuses a member whose org plan has phishing off, before grading (M-1)", async () => {
    st.user = { id: "u1", orgId: "org1" };
    st.phishingOn = false;
    const res = await post("mailbox-storage-notice", blank);
    expect(res.status).toBe(403);
    expect(st.calls).toHaveLength(0);
    expect((await res.json()).score).toBeUndefined();
  });
  it("lets the platform super-admin through even when the org plan has phishing off", async () => {
    st.user = { id: "u1", orgId: "org1", isPlatformAdmin: true };
    st.phishingOn = false;
    st.rpc = { data: [{ first_attempt: true, xp_earned: 12, attempts: 1, total_xp: 112 }], error: null };
    expect((await post("mailbox-storage-notice", blank)).status).toBe(200);
  });
  it("the practice case is graded without a database call, signed in or not", async () => {
    st.user = { id: "u1", orgId: null };
    const res = await post("how-it-works", blank);
    expect(res.status).toBe(200);
    expect(st.calls).toHaveLength(0);
  });
  it("rejects a bad body and an unknown case", async () => {
    expect((await post("mailbox-storage-notice", { verdict: "nope" })).status).toBe(400);
    expect((await post("no-such-case", blank)).status).toBe(404);
  });
  it("accepts actions with targets and a scope", async () => {
    const res = await post("sso-session-page", { ...blank, actions: ["check_clicks", { action: "block_url", targets: ["https://x.example/a"] }], scope: { accounts: ["j.lee"], hosts: [] } });
    expect(res.status).toBe(200);
  });
});
