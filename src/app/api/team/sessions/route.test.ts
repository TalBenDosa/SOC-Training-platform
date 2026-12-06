/**
 * POST /api/team/sessions: duplicate invitees are de-duplicated (QA L12), two people
 * on a single seat are refused up front, expired affiliations are filtered (M1), and a
 * pinned storyline is judged on the instantiated story (M7).
 */
import { describe, it, expect, vi, beforeEach } from "vitest";
import { fakeAdmin, user, type Op, type Result } from "../_testing/fakeAdmin";

vi.mock("server-only", () => ({}));
const state = { fits: true, ops: [] as Op[], rosterError: null as Result["error"], viewer: user() };
vi.mock("@/lib/auth/apiGuard", () => ({ requireTeamAdmin: vi.fn(async () => ({ user: user() })), getAuthedUser: vi.fn(async () => state.viewer) }));
vi.mock("@/lib/team/buildTimeline", () => ({
  resolveTeamStory: vi.fn((_c: string, _d: string, id: string | null) => (id === "known" ? { id, events: [] } : null)),
  teamStoryFilter: vi.fn(() => () => state.fits),
}));
const A = "11111111-1111-4111-8111-111111111111", B = "22222222-2222-4222-8222-222222222222";
const handler = (op: Op): Result => {
  state.ops.push(op);
  if (op.table === "org_members") return { data: [{ user_id: A }, { user_id: B }] };
  if (op.table === "team_sessions" && op.action === "insert") return { data: { id: "s-new" } };
  if (op.table === "team_session_members" && op.action === "insert") return { error: state.rosterError };
  // GET: my memberships, the org's sessions (team admin) or my sessions by id (everyone else).
  if (op.table === "team_session_members" && op.filters.some(f => f[1] === "user_id")) return { data: [{ session_id: "s-legacy", role: "instructor", status: "active" }, { session_id: "s-play", role: "t1", status: "active" }] };
  if (op.table === "team_session_members") return { data: [] };
  if (op.table === "team_sessions" && op.filters.some(f => f[0] === "eq" && f[1] === "org_id")) return { data: [{ id: "s-other", org_id: "org1", seed: "S" }, { id: "s-legacy", org_id: "org1", seed: "S" }, { id: "s-play", org_id: "org1", seed: "S" }] };
  if (op.table === "team_sessions" && op.filters.some(f => f[0] === "in" && f[1] === "id")) return { data: [{ id: "s-legacy", org_id: "org1", seed: "S" }, { id: "s-play", org_id: "org1", seed: "S" }] };
  return { data: null };
};
vi.mock("@/lib/supabase/admin", () => ({ getSupabaseAdminClient: () => fakeAdmin(handler).client }));

const { POST, GET } = await import("./route");
const create = (body: Record<string, unknown>) => POST(new Request("https://x", { method: "POST", body: JSON.stringify({ company_id: "nexacorp", difficulty: "medium", ...body }) }));
const rosterRows = () => state.ops.find(o => o.table === "team_session_members" && o.action === "insert")?.payload as { user_id: string; role: string }[];

beforeEach(() => { state.fits = true; state.ops = []; state.rosterError = null; state.viewer = user(); });

describe("POST /api/team/sessions", () => {
  it("a named organization: English-only, validated on the server, stored on the template environment", async () => {
    const bad = await create({ tenant_name: "אקמה", invites: [{ user_id: A, role: "t1" }] });
    expect(bad.status).toBe(400);
    expect((await bad.json()).error).toMatch(/English/);
    expect(state.ops.some(o => o.action === "insert")).toBe(false);
    expect((await create({ tenant_name: "nexacorp" })).status).toBe(400);   // a Live-SOC demo company's name
    const ok = await create({ company_id: "medcore", tenant_name: "Acme-Labs", invites: [{ user_id: A, role: "t1" }] });
    expect(ok.status).toBe(200);
    const row = state.ops.find(o => o.table === "team_sessions" && o.action === "insert")!.payload as { company_id: string; config: { tenant?: { name: string } } };
    expect(row.company_id).toBe("nexacorp");                 // the template, whatever company_id was sent
    expect(row.config.tenant).toEqual({ name: "Acme-Labs" });
  });

  it("L12: a repeated invitee becomes one roster row (the first role wins)", async () => {
    const res = await create({ invites: [{ user_id: A, role: "t1" }, { user_id: A, role: "t2" }, { user_id: B, role: "t2" }] });
    expect(res.status).toBe(200);
    expect(rosterRows().map(r => `${r.user_id}:${r.role}`)).toEqual([expect.stringMatching(/:instructor$/), `${A}:t1`, `${B}:t2`]);
  });

  it("two people on one single seat → 400 before anything is written", async () => {
    const res = await create({ invites: [{ user_id: A, role: "mgr" }, { user_id: B, role: "mgr" }] });
    expect(res.status).toBe(400);
    expect(state.ops.some(o => o.action === "insert")).toBe(false);
  });

  it("M1: invitees are checked against unexpired affiliations", async () => {
    await create({ invites: [{ user_id: A, role: "t1" }] });
    const om = state.ops.find(o => o.table === "org_members")!;
    expect(om.filters.some(f => f[0] === "or" && /affiliation_expires_at\.gt\./.test(f[1]))).toBe(true);
  });

  it("M7: a pinned storyline that doesn't fit (instantiated) → 400", async () => {
    state.fits = false;
    expect((await create({ scenario_id: "known" })).status).toBe(400);
    expect((await create({ scenario_id: "unknown" })).status).toBe(400);
    state.fits = true;
    expect((await create({ scenario_id: "known" })).status).toBe(200);
  });

  it("an attack plan: up to three storylines (or random) and a count, stored staff-only in config", async () => {
    expect((await create({ attack_count: 3, scenario_ids: ["known", "unknown", null] })).status).toBe(400);   // every chosen one is checked
    state.ops = [];
    const ok = await create({ attack_count: 3, scenario_ids: [null, "known", null] });
    expect(ok.status).toBe(200);
    const row = state.ops.find(o => o.table === "team_sessions" && o.action === "insert")!.payload as { scenario_id: string | null; config: { attacks?: unknown } };
    expect(row.scenario_id).toBe("known");
    expect(row.config.attacks).toEqual({ count: 3, slots: [null, "known"], bonus: true });
  });

  it("Run and play: the creator takes the playing seat and hidden attacks become random picks", async () => {
    const res = await create({ owner_seat: "t2", hide_attacks: true, scenario_ids: ["known", null], attack_count: 2, invites: [{ user_id: A, role: "t1" }] });
    expect(res.status).toBe(200);
    expect(rosterRows()[0].role).toBe("t2");
    const row = state.ops.find(o => o.table === "team_sessions" && o.action === "insert")!.payload as { config: { owner_plays: unknown; attacks: { count: number; slots: unknown[] } } };
    expect(row.config.owner_plays).toEqual({ role: "t2", hide_attacks: true });
    expect(row.config.attacks.count).toBe(2);
    expect(row.config.attacks.slots.every(x => x === null)).toBe(true);
  });

  it("Run and play as SOC Manager blocks a second manager invite", async () => {
    const res = await create({ owner_seat: "mgr", invites: [{ user_id: A, role: "mgr" }] });
    expect(res.status).toBe(400);
  });

  it("an unknown owner seat runs only (instructor seat)", async () => {
    await create({ owner_seat: "instructor", invites: [{ user_id: A, role: "t1" }] });
    expect(rosterRows()[0].role).toBe("instructor");
  });

  it("a roster conflict at insert is a 409 (and the half-made session is deleted)", async () => {
    state.rosterError = { code: "23505", message: 'duplicate key value violates unique constraint "team_session_single_seat"' };
    const res = await create({ invites: [{ user_id: A, role: "t1" }] });
    expect(res.status).toBe(409);
    expect(state.ops.some(o => o.table === "team_sessions" && o.action === "delete")).toBe(true);
  });
});

describe("GET /api/team/sessions: owner decision 2026-11", () => {
  type Row = { id: string; my_role: string | null; seed?: string };
  const list = async () => (await (await GET()).json()) as { sessions: Row[]; is_staff: boolean };

  it("an org admin lists every session of the org, with the staff fields", async () => {
    const body = await list();
    expect(body.is_staff).toBe(true);
    expect(body.sessions.map(s => s.id)).toEqual(["s-other", "s-legacy", "s-play"]);
    expect(body.sessions[0].seed).toBe("S");
    expect(body.sessions.find(s => s.id === "s-legacy")?.my_role).toBe("instructor");
  });

  it("an org instructor lists only the sessions they are seated in, redacted, a legacy instructor seat shown as observer", async () => {
    state.viewer = user({ orgRole: "instructor" });
    const body = await list();
    expect(body.is_staff).toBe(false);
    expect(body.sessions.map(s => s.id)).toEqual(["s-legacy", "s-play"]);
    expect(body.sessions.every(s => s.seed === undefined)).toBe(true);
    expect(Object.fromEntries(body.sessions.map(s => [s.id, s.my_role]))).toEqual({ "s-legacy": "observer", "s-play": "t1" });
  });
});

