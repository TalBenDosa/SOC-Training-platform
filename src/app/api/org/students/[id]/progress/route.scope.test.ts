// The org-admin activity timeline reads a learner's rows only after proving the learner
// is a member of the admin's OWN org, and every read is then filtered to that org.
import { describe, it, expect, vi, beforeEach } from "vitest";

vi.mock("server-only", () => ({}));
vi.mock("@/lib/auth/apiGuard", () => ({ requireOrgAdmin: vi.fn(async () => ({ user: { id: "admin-1", orgId: "org1" } })) }));

const st = { member: null as null | Record<string, unknown>, reads: [] as Array<{ table: string; filters: Array<[string, unknown]> }> };
vi.mock("@/lib/supabase/admin", () => ({
  getSupabaseAdminClient: () => ({
    from: (table: string) => {
      const rec = { table, filters: [] as Array<[string, unknown]> };
      if (table !== "org_members") st.reads.push(rec);
      const q: Record<string, unknown> = {};
      const done = async () => ({ data: [], error: null });
      for (const m of ["select", "order", "limit", "gte", "in", "or"]) q[m] = () => q;
      q.eq = (c: string, v: unknown) => { rec.filters.push([c, v]); return q; };
      q.is = (c: string, v: unknown) => { rec.filters.push([c, v]); return q; };
      q.range = done;
      q.maybeSingle = async () => ({ data: table === "org_members" ? st.member : null, error: null });
      q.then = (res: (v: unknown) => unknown) => done().then(res);
      return q;
    },
  }),
}));

const { GET } = await import("./route");
const get = (id: string) => GET(new Request(`https://x/api/org/students/${id}/progress`), { params: Promise.resolve({ id }) });

beforeEach(() => { st.member = null; st.reads = []; });

describe("GET /api/org/students/[id]/progress — org scope", () => {
  it("404s a learner who is not in the admin's org, and reads none of their rows", async () => {
    const res = await get("someone-else");
    expect(res.status).toBe(404);
    expect(st.reads).toHaveLength(0);
  });

  it("404s the platform super-admin", async () => {
    st.member = { user_id: "p", profiles: { is_platform_admin: true } };
    expect((await get("p")).status).toBe(404);
    expect(st.reads).toHaveLength(0);
  });

  it("filters every per-learner read to the admin's org", async () => {
    st.member = { user_id: "s1", profiles: { is_platform_admin: false } };
    const res = await get("s1");
    expect(res.status).toBe(200);
    expect(Array.isArray((await res.json()).timeline)).toBe(true);
    const orgScoped = ["dashboard_shifts", "task_attempts", "scenario_history", "room_progress", "dashboard_sessions", "dashboard_incidents", "quiz_progress", "learning_attempts", "lesson_progress", "edr_case_results"];
    for (const table of orgScoped) {
      const reads = st.reads.filter(r => r.table === table);
      expect(reads.length, table).toBeGreaterThan(0);
      for (const r of reads) {
        expect(r.filters, table).toContainEqual(["user_id", "s1"]);
        expect(r.filters, table).toContainEqual(["org_id", "org1"]);
      }
    }
  });
});
