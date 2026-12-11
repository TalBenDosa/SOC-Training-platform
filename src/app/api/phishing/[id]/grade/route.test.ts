// W2-6: XP for a phishing case is credited from the first graded attempt, on the server.
// The route grades for everyone; it credits XP only for a signed-in learner and only through
// record_phishing_attempt (migration 0156), and it never fails the grade when that is missing.
import { describe, it, expect, vi, beforeEach } from "vitest";

vi.mock("server-only", () => ({}));
const st: { user: { id: string; orgId: string | null } | null; rpc: { data: unknown; error: { message: string; code?: string } | null }; calls: unknown[] } = {
  user: null, rpc: { data: null, error: null }, calls: [],
};
vi.mock("@/lib/auth/apiGuard", () => ({ getAuthedUser: async () => st.user }));
vi.mock("@/lib/supabase/admin", () => ({
  getSupabaseAdminClient: () => ({ rpc: async (name: string, args: unknown) => { st.calls.push({ name, args }); return st.rpc; } }),
}));
const { POST } = await import("./route");
const post = (id: string, body: unknown) => POST(new Request(`https://x/api/phishing/${id}/grade`, { method: "POST", body: JSON.stringify(body) }), { params: Promise.resolve({ id }) });
const blank = { verdict: "malicious", flags: [], actions: [] };

beforeEach(() => { st.user = null; st.rpc = { data: null, error: null }; st.calls = []; });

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
  it("a database without 0156 still returns the grade", async () => {
    st.user = { id: "u1", orgId: null };
    st.rpc = { data: null, error: { message: "Could not find the function public.record_phishing_attempt", code: "PGRST202" } };
    const res = await post("mailbox-storage-notice", blank);
    expect(res.status).toBe(200);
    expect((await res.json()).xp).toBeNull();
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
