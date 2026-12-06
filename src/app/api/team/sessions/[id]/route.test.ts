/**
 * QA M1: a removed (`left`) member no longer reads the session (roster, names, meta) —
 * they get 403 { removed } the room turns into "you were removed". Staff see whose
 * access to the organisation expired (`lapsed`) so a wedged ready-check can be fixed.
 */
import { describe, it, expect, vi, beforeEach } from "vitest";
import { NextResponse } from "next/server";
import { fakeAdmin, user, eqOf, type Op, type Result } from "../../_testing/fakeAdmin";

const state = {
  user: user() as ReturnType<typeof user> | null,
  handler: (_op: Op): Result => ({ data: null }),
};
vi.mock("@/lib/auth/apiGuard", () => ({
  getAuthedUser: vi.fn(async () => state.user),
  requireTeamAdmin: vi.fn(async () => (state.user ? { user: state.user } : { error: NextResponse.json({}, { status: 401 }) })),
}));
vi.mock("@/lib/supabase/admin", () => ({ getSupabaseAdminClient: () => fakeAdmin(op => state.handler(op)).client }));

const { GET } = await import("./route");
const call = () => GET(new Request("https://x/api/team/sessions/s1"), { params: Promise.resolve({ id: "s1" }) });

const SESSION = { id: "s1", org_id: "org1", status: "lobby", company_id: "nexacorp", difficulty: "medium", seed: "SECRET", scenario_id: "story-x", config: {}, schema_version: 2 };
const MEMBERS = [
  { user_id: "u-staff", role: "instructor", status: "active", ready_at: null },
  { user_id: "p1", role: "t1", status: "ready", ready_at: null },
  { user_id: "p2", role: "t2", status: "invited", ready_at: null },     // affiliation expired
  { user_id: "gone", role: "t1", status: "left", ready_at: null },      // removed
];
const tables = (op: Op): Result => {
  if (op.table === "team_sessions") return { data: SESSION };
  if (op.table === "team_session_members") return { data: MEMBERS };
  if (op.table === "profiles") return { data: [{ id: "p1", handle: "dana", display_name: "Dana" }] };
  if (op.table === "org_members") return { data: [
    { user_id: "u-staff", status: "active", affiliation_expires_at: null },
    { user_id: "p1", status: "active", affiliation_expires_at: new Date(Date.now() + 86_400_000).toISOString() },
    { user_id: "p2", status: "active", affiliation_expires_at: new Date(Date.now() - 86_400_000).toISOString() },
  ] };
  return { data: null };
};

beforeEach(() => { state.user = user(); state.handler = tables; });

describe("GET /api/team/sessions/[id]", () => {
  it("a removed member gets 403 { removed } — no roster, no session meta", async () => {
    state.user = user({ id: "gone", orgRole: "student" });
    const res = await call();
    expect(res.status).toBe(403);
    const body = await res.json();
    expect(body).toMatchObject({ removed: true });
    expect(body.roster).toBeUndefined();
    expect(body.session).toBeUndefined();
  });

  it("a stranger still gets the plain 403", async () => {
    state.user = user({ id: "nobody", orgRole: "student" });
    const res = await call();
    expect(res.status).toBe(403);
    expect((await res.json()).removed).toBeUndefined();
  });

  it("an active player reads the room — without the answer key and without anyone's affiliation state", async () => {
    state.user = user({ id: "p1", orgRole: "student" });
    const res = await call();
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.session.seed).toBeUndefined();
    expect(body.roster.every((r: { lapsed?: boolean }) => r.lapsed === undefined)).toBe(true);
    expect(body.me).toMatchObject({ id: "p1", role: "t1", is_staff: false });
  });

  it("staff see which invitee's access expired (they can never mark ready)", async () => {
    const body = await (await call()).json();
    const byId = Object.fromEntries(body.roster.map((r: { user_id: string; lapsed?: boolean }) => [r.user_id, r.lapsed]));
    expect(byId).toMatchObject({ p1: false, p2: true });
    expect(byId["u-staff"]).toBeUndefined();   // the instructor row isn't judged
    expect(byId.gone).toBeUndefined();         // nor a removed member
    expect(body.session.seed).toBe("SECRET");
  });

  it("only reads org_members of the session's own org", async () => {
    const seen: Op[] = [];
    state.handler = op => { seen.push(op); return tables(op); };
    await call();
    const om = seen.find(o => o.table === "org_members");
    expect(eqOf(om!, "org_id")).toBe("org1");
  });
});

describe("GET /api/team/sessions/[id]: owner decision 2026-11 (team admin only)", () => {
  it("an org instructor who is not seated cannot read the session", async () => {
    state.user = user({ id: "ins", orgRole: "instructor" });
    expect((await call()).status).toBe(403);
  });

  it("an org instructor seated as t1 reads it as a player: no answer key, no staff flag", async () => {
    state.user = user({ id: "p1", orgRole: "instructor" });
    const body = await (await call()).json();
    expect(body.me).toMatchObject({ id: "p1", role: "t1", is_staff: false });
    expect(body.session.seed).toBeUndefined();
    expect(body.session.attack_plan).toBeUndefined();
  });

  it("an org instructor holding a legacy instructor seat reads as an observer, without the answer key", async () => {
    state.user = user({ id: "u-staff", orgRole: "instructor" });
    const body = await (await call()).json();
    expect(body.me).toMatchObject({ id: "u-staff", role: "observer", is_staff: false });
    expect(body.session.seed).toBeUndefined();
  });

  it("the org admin in the instructor seat keeps the seat and the staff view", async () => {
    const body = await (await call()).json();
    expect(body.me).toMatchObject({ id: "u-staff", role: "instructor", is_staff: true });
    expect(body.session.seed).toBe("SECRET");
  });
});

describe("GET /api/team/sessions/[id]: Run and play (Tal 2026-12-06)", () => {
  const playing = (status: string, hide: boolean) => (op: Op): Result => {
    if (op.table === "team_sessions") return { data: { ...SESSION, status, created_by: "u-admin", config: { owner_plays: { role: "t1", hide_attacks: hide }, attacks: { count: 2, slots: ["story-x", "story-y"], bonus: true } } } };
    if (op.table === "team_session_members") return { data: [{ user_id: "u-admin", role: "t1", status: "active", ready_at: null }, ...MEMBERS.slice(1)] };
    return tables(op);
  };

  it("an org admin seated as a player keeps the staff flag but reads no answer key while the shift is open", async () => {
    state.user = user({ id: "u-admin" });
    state.handler = playing("running", true);
    const body = await (await call()).json();
    expect(body.me).toMatchObject({ id: "u-admin", role: "t1", is_staff: true, plays: true });
    expect(body.session.seed).toBeUndefined();
    expect(body.session.config).toBeUndefined();
    expect(body.session.scenario_id).toBeUndefined();
    expect(body.session.attack_plan.slots.every((x: unknown) => x === null)).toBe(true);
  });

  it("with the attacks not hidden, the playing admin still gets no seed or config", async () => {
    state.user = user({ id: "u-admin" });
    state.handler = playing("lobby", false);
    const body = await (await call()).json();
    expect(body.session.seed).toBeUndefined();
    expect(body.session.attack_plan.slots).toEqual(["story-x", "story-y"]);
  });

  it("after the shift ends the playing admin gets the full staff view", async () => {
    state.user = user({ id: "u-admin" });
    state.handler = playing("ended", true);
    const body = await (await call()).json();
    expect(body.me.plays).toBeUndefined();
    expect(body.session.seed).toBe("SECRET");
  });
});
