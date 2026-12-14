// Backend E2E test — exercises the WHOLE database backend (schema, RLS,
// functions, triggers, guards, enrollment, XP recompute, licensing, purge)
// against the real migrations in an in-memory Postgres (PGlite), with thin
// Supabase-auth shims. Complements scripts/test-multitenancy-local.mjs (which
// focuses on the two-college isolation scenario).
//
// Run: node scripts/test-backend-e2e.mjs   (no Docker/Supabase needed)
import { PGlite } from "@electric-sql/pglite";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join, dirname } from "node:path";
import { randomUUID } from "node:crypto";
import { PLATFORM_SHIM } from "./lib/supabase-platform-shim.mjs";

const MIG = join(dirname(fileURLToPath(import.meta.url)), "..", "supabase", "migrations");
const INTERNAL = "d0d0d0d0-0000-4000-8000-000000000000";
let pass = 0, fail = 0; const failures = [];
function check(name, cond, extra = "") {
  if (cond) { pass++; } else { fail++; failures.push(name + (extra ? ` — ${extra}` : "")); }
  console.log(`  ${cond ? "✅" : "❌"} ${name}${extra ? `  (${extra})` : ""}`);
}
function group(t) { console.log(`\n\x1b[1m${t}\x1b[0m`); }

const SHIM = `
create schema if not exists auth;
create table if not exists auth.users (id uuid primary key default gen_random_uuid(), email text, raw_user_meta_data jsonb default '{}', raw_app_meta_data jsonb default '{}', created_at timestamptz default now(), last_sign_in_at timestamptz);
create table if not exists auth.sessions (id uuid primary key default gen_random_uuid(), user_id uuid references auth.users(id) on delete cascade, created_at timestamptz default now(), updated_at timestamptz);
create or replace function auth.uid() returns uuid language sql stable as $f$ select nullif(current_setting('request.jwt.claims',true)::jsonb->>'sub','')::uuid $f$;
create or replace function auth.jwt() returns jsonb language sql stable as $f$ select coalesce(nullif(current_setting('request.jwt.claims',true),'')::jsonb,'{}') $f$;
do $d$ begin if not exists(select from pg_roles where rolname='anon') then create role anon; end if; if not exists(select from pg_roles where rolname='authenticated') then create role authenticated; end if; if not exists(select from pg_roles where rolname='supabase_auth_admin') then create role supabase_auth_admin; end if; if not exists(select from pg_roles where rolname='service_role') then create role service_role; end if; end $d$;
grant usage on schema public, auth to anon, authenticated, service_role, supabase_auth_admin;
alter default privileges in schema public grant select, insert, update, delete on tables to authenticated, anon;
alter default privileges in schema public grant execute on functions to anon, authenticated;
create or replace function public.uuid_generate_v4() returns uuid language sql as $f$ select gen_random_uuid() $f$;`;

const db = new PGlite();
await db.exec(SHIM);
await db.exec(PLATFORM_SHIM);   // storage / pg_cron / realtime stand-ins (scripts/lib/supabase-platform-shim.mjs)
for (const f of readdirSync(MIG).filter(f => f.endsWith(".sql")).sort()) {
  await db.exec(readFileSync(join(MIG, f), "utf8").replace(/create extension[^;]*;/gi, ""));
}
const q = (sql, p = []) => db.query(sql, p);
const one = async (sql, p = []) => (await q(sql, p)).rows[0];

// helpers
async function makeOrg(name, seats, opts = {}) {
  const id = randomUUID();
  await q(`insert into public.organizations (id,name,slug,seat_limit,status,starts_at,expires_at,allowed_domains) values ($1,$2,$3,$4,$5,now(),$6,$7)`,
    [id, name, name.toLowerCase().replace(/[^a-z0-9]+/g, "-") + "-" + id.slice(0, 4), seats, opts.status ?? "active", opts.expires ?? null, opts.domains ?? []]);
  return id;
}
const ISO = ms => new Date(Date.now() + ms).toISOString();
async function invite(org, role = "student", opts = {}) {
  const token = randomUUID();
  const expires = opts.expires ?? ISO(14 * 864e5);
  // 0029: student invitations must NAME their recipient (email) — the
  // anonymous class-link shape is rejected by the trigger. Staff invites may
  // stay generic. Pass opts.email for any student invite that will be redeemed.
  await q(`insert into public.invitations (org_id,role,email,token,expires_at,accepted_at) values ($1,$2,$3,$4,$5,$6)`,
    [org, role, opts.email ?? null, token, expires, opts.accepted ?? null]);
  return token;
}
async function signup(email, meta = {}) {
  const uid = randomUUID();
  await q(`insert into auth.users (id,email,raw_user_meta_data) values ($1,$2,$3)`, [uid, email, JSON.stringify(meta)]);
  return uid;
}
async function claims(uid) {
  const r = await one(`select public.custom_access_token_hook(jsonb_build_object('user_id',$1::text,'claims',jsonb_build_object('sub',$1::text))) e`, [uid]);
  return r.e.claims;
}
async function asUser(uid, fn) {
  const c = await claims(uid);
  await q(`select set_config('request.jwt.claims',$1,false)`, [JSON.stringify(c)]);
  await db.exec(`set role authenticated`);
  try { return await fn(c); } finally { await db.exec(`reset role`); await q(`select set_config('request.jwt.claims','{}',false)`); }
}

// ═══════════════════════════════════════════════════════════════════════════
group("A) Schema & RLS enablement");
const tenantTables = ["profiles", "user_progress", "room_progress", "dashboard_sessions", "scenario_history", "ai_usage", "organizations", "org_members", "invitations", "audit_log"];
for (const t of tenantTables) {
  const r = await one(`select relrowsecurity rls from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' and c.relname=$1`, [t]);
  check(`RLS enabled on ${t}`, r?.rls === true);
}
for (const t of ["profiles", "user_progress", "room_progress", "dashboard_sessions", "scenario_history", "organizations", "org_members"]) {
  const r = await one(`select count(*)::int n from pg_policies where schemaname='public' and tablename=$1`, [t]);
  check(`${t} has RLS policies`, (r?.n ?? 0) >= 1, `${r?.n} policies`);
}
const orgIdCols = await q(`select table_name from information_schema.columns where table_schema='public' and column_name='org_id' and table_name = any($1)`, [tenantTables]);
check("org_id present on all core per-tenant tables", orgIdCols.rows.length >= 7, `${orgIdCols.rows.length} tables`);

// ═══════════════════════════════════════════════════════════════════════════
group("B) Functions");
check("handle_available rejects reserved 'admin'", (await one(`select public.handle_available('admin') v`)).v === false);
check("handle_available rejects too-short 'ab'", (await one(`select public.handle_available('ab') v`)).v === false);
check("handle_available accepts a fresh handle", (await one(`select public.handle_available('brand_new_handle') v`)).v === true);

// 0028 closed open signup: every harness user now needs a real entry door.
// One shared harness org + one multi-use affiliation code covers all the
// throwaway accounts below — which also exercises, for free, that a code is
// usable by MANY students inside its 24h window (it is a class code, not a
// one-shot invite).
const harnessOrg = await makeOrg("Harness Co", 50);
await q(`insert into public.org_codes (org_id, code) values ($1, 'HARNESS9')`, [harnessOrg]);
const HARNESS = { org_code: "HARNESS9" };

const capOrg = await makeOrg("Cap Co", 1);
const capU1 = await signup("cap1@x.io", HARNESS);
await q(`select public.attach_member_if_seat_available($1,$2,'student')`, [capOrg, capU1]);
check("attach: first member fills the single seat", (await one(`select count(*)::int n from public.org_members where org_id=$1 and status='active'`, [capOrg])).n === 1);
const capU2 = await signup("cap2@x.io", HARNESS);
let capErr = null; try { await q(`select public.attach_member_if_seat_available($1,$2,'student')`, [capOrg, capU2]); } catch (e) { capErr = e.message; }
check("attach: beyond seat limit raises seat_limit_reached", /seat_limit_reached/.test(capErr ?? ""));
check("attach: re-adding an existing member returns 'updated' (no seat)", (await one(`select public.attach_member_if_seat_available($1,$2,'instructor') v`, [capOrg, capU1])).v === "updated");

const emailU = await signup("findme@college.ac.il", HARNESS);
check("find_user_id_by_email resolves a real email", (await one(`select public.find_user_id_by_email('findme@college.ac.il') v`)).v === emailU);
check("find_user_id_by_email returns null for unknown", (await one(`select public.find_user_id_by_email('nobody@nowhere.io') v`)).v === null);

const invOrg = await makeOrg("Inv Co", 50);
const tokValid = await invite(invOrg, "student");
check("resolve_invitation: valid token → valid=true + org name", (await one(`select valid from public.resolve_invitation($1)`, [tokValid])).valid === true);
await q(`update public.invitations set expires_at = now() - interval '1 day' where token=$1`, [tokValid]);
check("resolve_invitation: expired token → valid=false", (await one(`select valid from public.resolve_invitation($1)`, [tokValid])).valid === false);

const expOrg = await makeOrg("Exp Co", 10, { expires: ISO(-864e5) });
const expiredCount = (await one(`select public.expire_due_orgs() v`)).v;
check("expire_due_orgs flips a past-due org to 'expired'", (await one(`select status from public.organizations where id=$1`, [expOrg])).status === "expired", `returned ${expiredCount}`);

// ═══════════════════════════════════════════════════════════════════════════
group("C) Triggers");
// enrollment via invite token
const enrOrg = await makeOrg("Enroll Co", 50);
const enrTok = await invite(enrOrg, "student", { email: "student1@x.io" });
const enrU = await signup("student1@x.io", { invitation_token: enrTok, handle: "student1" });
check("handle_new_user: invite token assigns the right org", (await one(`select org_id from public.profiles where id=$1`, [enrU])).org_id === enrOrg);
check("handle_new_user: invite marked accepted", (await one(`select accepted_at is not null a from public.invitations where token=$1`, [enrTok])).a === true);
// 0028 REVERSED two old behaviors, and these checks pin the reversal so a
// revert of the migration fails loudly here:
//   - a matching email domain used to auto-enroll → now it does NOT bypass the
//     code requirement (the allowlist path was removed);
//   - "no signal → internal org" used to be the default → now open signup
//     RAISES signup_requires_code.
const domOrg = await makeOrg("Domain Co", 50, { domains: ["sapir.ac.il"] });
let domErr = null; try { await signup("dana@sapir.ac.il", { handle: "dana_d" }); } catch (e) { domErr = e.message; }
check("handle_new_user: matching domain NO LONGER bypasses the code requirement", /signup_requires_code/.test(domErr ?? ""), domErr ?? "signup succeeded");
void domOrg; // the org exists precisely to prove its domain no longer admits anyone
let defErr = null; try { await signup("random@gmail.com", { handle: "randomguy" }); } catch (e) { defErr = e.message; }
check("handle_new_user: open signup (no code, no invite) is refused", /signup_requires_code/.test(defErr ?? ""), defErr ?? "signup succeeded");
// invite to a full org → signup fails
const fullOrg = await makeOrg("Full Co", 1);
await q(`select public.attach_member_if_seat_available($1,$2,'student')`, [fullOrg, await signup("seat@x.io", HARNESS)]);
const fullTok = await invite(fullOrg, "student", { email: "late@x.io" });
let fullErr = null; try { await signup("late@x.io", { invitation_token: fullTok }); } catch (e) { fullErr = e.message; }
check("handle_new_user: invite to a FULL org fails the signup", /seat_limit_reached/.test(fullErr ?? ""));

// XP recompute trigger
const xpU = await signup("xp@x.io", { ...HARNESS, handle: "xpuser" });
await q(`insert into public.room_progress (user_id,org_id,room_id,completed_task_ids,xp_earned,completed_at) values ($1,$2,'r1','[]',150, now())`, [xpU, INTERNAL]);
check("recompute_user_xp: room XP reflected in profiles.xp", (await one(`select xp from public.profiles where id=$1`, [xpU])).xp === 150);
await q(`insert into public.scenario_history (user_id,org_id,slug,title,score,xp_earned,time_taken,completed_at) values ($1,$2,'s1','S',90,50,120, now())`, [xpU, INTERNAL]);
check("recompute_user_xp: scenario XP adds up (150+50=200)", (await one(`select xp from public.profiles where id=$1`, [xpU])).xp === 200);

// guard trigger: user cannot escalate own privileged columns
await asUser(xpU, async () => {
  await q(`update public.profiles set role='admin', is_platform_admin=true, org_id=$1 where id=$2`, [enrOrg, xpU]);
});
const guarded = await one(`select role, is_platform_admin, org_id from public.profiles where id=$1`, [xpU]);
check("guard: user cannot self-set role='admin'", guarded.role !== "admin");
check("guard: user cannot self-set is_platform_admin", guarded.is_platform_admin === false);
// xpU joined via the harness code (0028 closed the internal-org default), so
// "didn't move" now means "still in harnessOrg" — the guard's actual promise
// is that the self-update to enrOrg did not stick.
check("guard: user cannot move own org_id", guarded.org_id === harnessOrg && guarded.org_id !== enrOrg);

// touch_updated_at
const before = (await one(`select updated_at from public.user_progress where user_id=$1`, [xpU]))?.updated_at;
await q(`update public.user_progress set cleared_companies='["x"]' where user_id=$1`, [xpU]);
const after = (await one(`select updated_at from public.user_progress where user_id=$1`, [xpU]))?.updated_at;
check("touch_updated_at bumps updated_at on write", before && after && new Date(after) >= new Date(before));

// ═══════════════════════════════════════════════════════════════════════════
group("D) RLS isolation (2 orgs)");
const A = await makeOrg("College A", 50), B = await makeOrg("College B", 50);
const aTok = await invite(A, "student", { email: "a1@x.io" }), bTok = await invite(B, "student", { email: "b1@x.io" });
const a1 = await signup("a1@x.io", { invitation_token: aTok, handle: "a1" });
const b1 = await signup("b1@x.io", { invitation_token: bTok, handle: "b1" });
await q(`insert into public.room_progress (user_id,org_id,room_id,completed_task_ids,xp_earned) values ($1,$2,'r','[]',10)`, [a1, A]);
await q(`insert into public.room_progress (user_id,org_id,room_id,completed_task_ids,xp_earned) values ($1,$2,'r','[]',10)`, [b1, B]);
await asUser(a1, async () => {
  check("A sees only its own room_progress", (await q(`select org_id from public.room_progress`)).rows.every(r => r.org_id === A));
  check("A cannot read B's row", (await one(`select count(*)::int n from public.room_progress where user_id=$1`, [b1])).n === 0);
  check("A sees only its own organization", (await q(`select id from public.organizations`)).rows.every(r => r.id === A));
  check("A sees only its own org_members", (await q(`select distinct org_id from public.org_members`)).rows.every(r => r.org_id === A));
  let w = false; try { await q(`insert into public.room_progress (user_id,org_id,room_id,completed_task_ids,xp_earned) values ($1,$2,'evil','[]',1)`, [a1, B]); } catch { w = true; }
  check("A cannot WRITE into B (WITH CHECK)", w);
  check("A cannot read invitations (deny-all client)", (await q(`select * from public.invitations`).catch(() => ({ rows: [] }))).rows.length === 0);
  check("A cannot read audit_log (deny-all client)", (await q(`select * from public.audit_log`).catch(() => ({ rows: [] }))).rows.length === 0);
});

// ═══════════════════════════════════════════════════════════════════════════
group("E) purge_org completeness");
const P = await makeOrg("Purge Co", 50);
const pTok = await invite(P, "student", { email: "pu@x.io" });
const pu = await signup("pu@x.io", { invitation_token: pTok, handle: "pu" });
await q(`insert into public.room_progress (user_id,org_id,room_id,completed_task_ids,xp_earned) values ($1,$2,'r','[]',10)`, [pu, P]);
await q(`insert into public.dashboard_sessions (user_id,org_id,played_at,xp_earned,detect_rate,avg_catch_ms,attacks_caught_count,attacks_presented_count) values ($1,$2,now(),5,50,1000,1,2)`, [pu, P]);
await q(`select public.purge_org($1)`, [P]);
check("purge_org: org deleted", (await one(`select count(*)::int n from public.organizations where id=$1`, [P])).n === 0);
check("purge_org: room_progress cleared", (await one(`select count(*)::int n from public.room_progress where org_id=$1`, [P])).n === 0);
check("purge_org: dashboard_sessions cleared", (await one(`select count(*)::int n from public.dashboard_sessions where org_id=$1`, [P])).n === 0);
check("purge_org: invitations cleared", (await one(`select count(*)::int n from public.invitations where org_id=$1`, [P])).n === 0);
check("purge_org: account re-homed to internal (login survives)", (await one(`select org_id from public.profiles where id=$1`, [pu])).org_id === INTERNAL);
let purgeInternal = null; try { await q(`select public.purge_org($1)`, [INTERNAL]); } catch (e) { purgeInternal = e.message; }
check("purge_org refuses to delete the internal org", /cannot_purge_internal/.test(purgeInternal ?? ""));

// ═══════════════════════════════════════════════════════════════════════════
group("F) Licensing (hook claims)");
const susOrg = await makeOrg("Suspended Co", 50, { status: "suspended" });
const susTok = await invite(susOrg, "student", { email: "sus@x.io" });
const susU = await signup("sus@x.io", { invitation_token: susTok, handle: "susu" });
check("suspended org → hook org_active=false", (await claims(susU)).org_active === false);
const okOrg = await makeOrg("Active Co", 50);
const okTok = await invite(okOrg, "student", { email: "ok@x.io" });
const okU = await signup("ok@x.io", { invitation_token: okTok, handle: "okok" });
const okC = await claims(okU);
check("active org → org_active=true + org_name + org_role", okC.org_active === true && okC.org_name === "Active Co" && okC.org_role === "student");

// ═══════════════════════════════════════════════════════════════════════════
group("G) Security-audit fixes (0016)");
// C1 — leaderboard view must not exist (anon/cross-tenant leak).
check("C1: leaderboard view removed", (await one(`select to_regclass('public.leaderboard') v`)).v === null);
// H1 — 0001 content tables: either dropped (0015) or RLS-enabled with grants revoked.
for (const t of ["learning_paths", "modules", "lessons", "scenarios", "badges"]) {
  const r = await one(`select relrowsecurity rls from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' and c.relname=$1`, [t]);
  check(`H1: ${t} locked down (dropped or RLS on)`, r === undefined || r.rls === true, r === undefined ? "dropped" : `rls=${r.rls}`);
}
// M3 — a student sees only their OWN org_members row, not the whole roster.
const rOrg = await makeOrg("Roster Co", 50);
const rTok1 = await invite(rOrg, "student", { email: "rs1@x.io" }), rTok2 = await invite(rOrg, "student", { email: "rs2@x.io" });
const rStudent = await signup("rs1@x.io", { invitation_token: rTok1, handle: "rs1" });
await signup("rs2@x.io", { invitation_token: rTok2, handle: "rs2" }); // classmate
await asUser(rStudent, async () => {
  const rows = (await q(`select user_id from public.org_members`)).rows;
  check("M3: student sees only own membership row", rows.length === 1 && rows[0].user_id === rStudent, `${rows.length} rows`);
});
// M2 — reactivating a removed member into a now-full org is refused.
const m2Org = await makeOrg("Reactivate Co", 1);
const m2u1 = await signup("m2a@x.io", HARNESS), m2u2 = await signup("m2b@x.io", HARNESS);
await q(`select public.attach_member_if_seat_available($1,$2,'student')`, [m2Org, m2u1]); // fills the 1 seat
await q(`update public.org_members set status='removed' where org_id=$1 and user_id=$2`, [m2Org, m2u1]); // frees it
await q(`select public.attach_member_if_seat_available($1,$2,'student')`, [m2Org, m2u2]); // re-fills the seat
let m2Err = null; try { await q(`select public.attach_member_if_seat_available($1,$2,'student')`, [m2Org, m2u1]); } catch (e) { m2Err = e.message; }
check("M2: reactivation into a full org raises seat_limit_reached", /seat_limit_reached/.test(m2Err ?? ""));
// H2 — purge_org succeeds even when the org has audit_log rows.
const h2Org = await makeOrg("Audit Purge Co", 50);
await q(`insert into public.audit_log (org_id, action) values ($1,'org.create')`, [h2Org]);
let h2Err = null; try { await q(`select public.purge_org($1)`, [h2Org]); } catch (e) { h2Err = e.message; }
check("H2: purge_org clears an org that has audit_log rows", h2Err === null && (await one(`select count(*)::int n from public.organizations where id=$1`, [h2Org])).n === 0, h2Err ?? "");
check("H2: audit_log row survives purge (org_id nulled)", (await one(`select count(*)::int n from public.audit_log where action='org.create' and org_id is null`)).n >= 1);

// ═══════════════════════════════════════════════════════════════════════════
group("H) Right-to-deletion queue (0027)");
// The properties asserted here are the ones the API relies on but cannot prove
// about itself: that a request is visible ONLY to its subject and their own
// college, and that erasing the person really does erase the request. If the
// cascade were missing, an approved deletion would leave an orphan row naming
// someone who no longer exists — personal data surviving its own deletion.
const dOrgA = await makeOrg("Deletion College A", 50);
const dOrgB = await makeOrg("Deletion College B", 50);
const dStudent = await signup("del-s1@x.io", { invitation_token: await invite(dOrgA, "student", { email: "del-s1@x.io" }), handle: "dels1" });
const dMate    = await signup("del-s2@x.io", { invitation_token: await invite(dOrgA, "student", { email: "del-s2@x.io" }), handle: "dels2" });
const dOtherA  = await signup("del-o1@x.io", { invitation_token: await invite(dOrgB, "student", { email: "del-o1@x.io" }), handle: "delo1" });
await q(`update public.org_members set role='org_admin' where org_id=$1 and user_id=$2`, [dOrgB, dOtherA]);

await q(
  `insert into public.account_deletion_requests (user_id, org_id, reason) values ($1,$2,'leaving the course')`,
  [dStudent, dOrgA],
);

// One open request per person — a double click must not create a second row.
let dupErr = null;
try {
  await q(`insert into public.account_deletion_requests (user_id, org_id) values ($1,$2)`, [dStudent, dOrgA]);
} catch (e) { dupErr = e.message; }
check("0027: a second open request for the same user is refused", dupErr !== null);

await asUser(dStudent, async () => {
  const rows = (await q(`select id from public.account_deletion_requests`)).rows;
  check("0027: subject sees their own request", rows.length === 1, `${rows.length} rows`);
});

await asUser(dMate, async () => {
  const rows = (await q(`select id from public.account_deletion_requests`)).rows;
  check("0027: a classmate sees nothing", rows.length === 0, `${rows.length} rows`);
});

// The cross-tenant case: an org_admin of a DIFFERENT college must not see it.
await asUser(dOtherA, async () => {
  const rows = (await q(`select id from public.account_deletion_requests`)).rows;
  check("0027: another college's admin sees nothing", rows.length === 0, `${rows.length} rows`);
});

// No client role may decide a request — approving one erases an account, so it
// must stay a service-role operation behind the API guard.
// Note the failure MODE: this raises `permission denied`, it does not quietly
// update zero rows. The table's UPDATE grant is revoked outright, so the
// statement is rejected before RLS is ever consulted — a strictly stronger
// guarantee than a policy that filters the row set, and worth pinning as such.
await asUser(dStudent, async () => {
  let updErr = null;
  try {
    await q(`update public.account_deletion_requests set status='completed' where user_id=$1`, [dStudent]);
  } catch (e) { updErr = e.message; }
  check("0027: subject cannot self-approve (grant revoked, not just filtered)", /permission denied/i.test(updErr ?? ""), updErr ?? "no error raised");
});

// The cascade: deleting the profile must take the request with it.
await q(`delete from public.profiles where id=$1`, [dStudent]);
check(
  "0027: request cascades away when the account is deleted",
  (await one(`select count(*)::int n from public.account_deletion_requests where user_id=$1`, [dStudent])).n === 0,
);

// ═══════════════════════════════════════════════════════════════════════════
group("I) Org affiliation codes (0028)");
// The student entry model: email + class code, 24h code window, same-org-only
// renewal. Enrolment never expires (0137, Tal 2026-12-02): the 100-day clock
// from 0028 is retired and affiliation_expires_at stays null. Each check pins a
// rule the API relies on but cannot prove about itself.
const iOrgA = await makeOrg("Code College A", 50);
const iOrgB = await makeOrg("Code College B", 50);
await q(`insert into public.org_codes (org_id, code) values ($1, 'AAACODE7')`, [iOrgA]);
await q(`insert into public.org_codes (org_id, code) values ($1, 'BBBCODE7')`, [iOrgB]);

// Sloppy input (lowercase, padded) must still land in the right org — the code
// is typed off a projector, and case-sensitivity would generate support load.
const iStu = await signup("code-stu@x.io", { org_code: "  aaacode7 ", handle: "codestu" });
check("0028: sloppy-cased code joins the right org", (await one(`select org_id from public.profiles where id=$1`, [iStu])).org_id === iOrgA);
const iAff = (await one(`select affiliation_expires_at from public.org_members where user_id=$1 and org_id=$2`, [iStu, iOrgA])).affiliation_expires_at;
check("0137: code-joined student's enrolment never expires (no affiliation clock)", iAff === null, `affiliation_expires_at = ${iAff}`);

// Expired code → refused with the named error.
await q(`update public.org_codes set expires_at = now() - interval '1 minute' where code = 'BBBCODE7'`);
let iExpErr = null; try { await signup("code-late@x.io", { org_code: "BBBCODE7" }); } catch (e) { iExpErr = e.message; }
check("0028: an expired code refuses signup (org_code_invalid)", /org_code_invalid/.test(iExpErr ?? ""), iExpErr ?? "signup succeeded");

// No write can restart the clock (0137 trigger): a direct expiry write and a
// renewal with the org's own code both leave it null. Another org's code must
// still NOT move a student between tenants through the renewal door.
await q(`update public.org_members set affiliation_expires_at = now() - interval '1 day' where user_id=$1`, [iStu]);
const iForced = (await one(`select affiliation_expires_at from public.org_members where user_id=$1 and org_id=$2`, [iStu, iOrgA])).affiliation_expires_at;
check("0137: a direct expiry write is cleared by the trigger", iForced === null, `affiliation_expires_at = ${iForced}`);
await q(`select public.renew_affiliation($1, 'AAACODE7')`, [iStu]);
const iRenewed = (await one(`select affiliation_expires_at from public.org_members where user_id=$1 and org_id=$2`, [iStu, iOrgA])).affiliation_expires_at;
check("0137: renewal with the org's own code keeps the enrolment open-ended", iRenewed === null, `affiliation_expires_at = ${iRenewed}`);
await q(`update public.org_codes set expires_at = now() + interval '1 hour' where code = 'BBBCODE7'`);
let iWrongErr = null; try { await q(`select public.renew_affiliation($1, 'BBBCODE7')`, [iStu]); } catch (e) { iWrongErr = e.message; }
check("0028: renewal with ANOTHER org's code is refused (org_code_wrong_org)", /org_code_wrong_org/.test(iWrongErr ?? ""), iWrongErr ?? "renewal succeeded");

// RLS: an org admin reads their own org's codes; a student reads none; an
// admin of another org reads none of A's.
const iAdmTokA = await invite(iOrgA, "org_admin");
const iAdmA = await signup("code-adm-a@x.io", { invitation_token: iAdmTokA, handle: "codeadma" });
await asUser(iAdmA, async () => {
  const rows = (await q(`select code from public.org_codes`)).rows;
  check("0028 RLS: org admin sees own org's codes only", rows.length === 1 && rows[0].code === "AAACODE7", `${rows.length} rows`);
});
await asUser(iStu, async () => {
  const rows = (await q(`select code from public.org_codes`)).rows;
  check("0028 RLS: a student sees no codes", rows.length === 0, `${rows.length} rows`);
});

// 0029: the anonymous class-link shape is dead — a generic student invite is
// refused even with a valid unexpired token, while NAMED student invites keep
// working (proven by every student signup above). A revert of 0029 fails here.
const genTok = await invite(iOrgA, "student"); // email deliberately null
let genErr = null; try { await signup("generic-victim@x.io", { invitation_token: genTok }); } catch (e) { genErr = e.message; }
check("0029: generic (email-less) student invite is refused", /student_invite_requires_code/.test(genErr ?? ""), genErr ?? "signup succeeded");

// ── 0097 (QA-TEAM-1/6): Team SOC escalation rounds ───────────────────────────
// ── 0099: team exercises per organization ─────────────────────────────────────
group("0099 — organizations.team_session_limit: NULL = unlimited, never negative");
{
  const col = await one(`select data_type, is_nullable from information_schema.columns where table_schema='public' and table_name='organizations' and column_name='team_session_limit'`);
  check("0099: column exists, integer, nullable", col?.data_type === "integer" && col?.is_nullable === "YES", JSON.stringify(col));
  const org = (await one(`select id from public.organizations limit 1`))?.id;
  let neg = null;
  try { await q(`update public.organizations set team_session_limit = -1 where id = $1`, [org]); } catch (e) { neg = e.message; }
  check("0099: a negative limit is refused", /team_session_limit/.test(neg ?? ""), neg ?? "accepted");
  await q(`update public.organizations set team_session_limit = 3 where id = $1`, [org]);
  check("0099: a limit can be set", (await one(`select team_session_limit n from public.organizations where id = $1`, [org])).n === 3);
  await q(`update public.organizations set team_session_limit = null where id = $1`, [org]);
}

// ── 0098: a written answer to an inject (Action-required box) ─────────────────
group("0098 — Team SOC: inject.responded is a player action while running");
{
  const allowed = async (type, role, status) => (await one(`select public.session_action_allowed($1,$2,$3) as ok`, [type, role, status])).ok;
  check("0098: Tier-2 may answer an inject while running", await allowed("inject.responded", "t2", "running") === true);
  check("0098: Tier-1 may answer an inject while running", await allowed("inject.responded", "t1", "running") === true);
  check("0098: not in the lobby", await allowed("inject.responded", "t2", "lobby") === false);
  check("0098: the instructor seat does not answer injects", await allowed("inject.responded", "instructor", "running") === false);
  check("0098: earlier rules unchanged (ticket.answered stays Tier-1)", await allowed("ticket.answered", "t1", "running") === true && await allowed("ticket.answered", "t2", "running") === false);
}

group("0097 — Team SOC: a re-escalated case can be resolved; a closed round takes no more work");
{
  const ts = (await one(`insert into public.team_sessions (org_id, company_id, status) values ($1, 'nexacorp', 'running') returning id`, [INTERNAL])).id;
  const t1 = iStu, t2 = iAdmA;   // two existing accounts (the enrollment trigger guards direct inserts)
  let seq = 0;
  const ev = (type, actor, payload) => q(`insert into public.session_events (session_id, seq, actor_id, type, payload) values ($1,$2,$3,$4,$5)`, [ts, ++seq, actor, type, JSON.stringify(payload)]);
  const validate = async (uid, type, payload) => { try { await q(`select public.team_validate_action($1,$2,$3,$4)`, [ts, uid, type, JSON.stringify(payload)]); return null; } catch (e) { return e.message; } };
  await ev("feed.event", null, { id: "X1" });
  await ev("escalation.requested", t1, { event_id: "X1" });
  await ev("escalation.bounced", t2, { event_id: "X1", reason: "need the parent process" });
  const ackAfterBounce = await validate(t2, "escalation.acknowledged", { event_id: "X1" });
  check("0097: a bounced round refuses a stale acknowledge (case_closed)", /case_closed/.test(ackAfterBounce ?? ""), ackAfterBounce ?? "accepted");
  await ev("escalation.requested", t1, { event_id: "X1" });            // round 2
  await ev("escalation.acknowledged", t2, { event_id: "X1" });
  const resolveRound2 = await validate(t2, "escalation.resolved", { event_id: "X1" });
  check("0097: round 2 of a re-escalated case can be resolved", resolveRound2 === null || !/case_closed/.test(resolveRound2), resolveRound2 ?? "ok");
  await ev("escalation.resolved", t2, { event_id: "X1" });
  const secondResolve = await validate(t2, "escalation.resolved", { event_id: "X1" });
  check("0097: resolving the same round twice is refused (case_closed)", /case_closed/.test(secondResolve ?? ""), secondResolve ?? "accepted");
}

group("0112 — Tier-3 case work (sweeps, scope register, readiness verdict)");
{
  const ok = async (t, r, st) => (await one(`select public.session_action_allowed($1,$2,$3) v`, [t, r, st])).v;
  for (const t of ["t3.scan", "t3.scope.entity", "t3.readiness"]) {
    check(`0112: Tier-3 may send ${t} while running`, await ok(t, "t3", "running") === true);
    check(`0112: Tier-2 may not send ${t}`, await ok(t, "t2", "running") === false);
    check(`0112: not in the lobby (${t})`, await ok(t, "t3", "lobby") === false);
  }
  check("0112: earlier rules unchanged (forensic.report stays Tier-3, rtr.action Tier-2/3)", await ok("forensic.report", "t3", "running") === true && await ok("rtr.action", "t2", "running") === true && await ok("forensic.report", "t2", "running") === false);
}

group("0113 — Tier-3 own work (consults, closure review)");
{
  const ok = async (t, r, st) => (await one(`select public.session_action_allowed($1,$2,$3) v`, [t, r, st])).v;
  check("0113: Tier-2 may ask a consult", await ok("consult.asked", "t2", "running") === true);
  check("0113: Tier-3 may not ask a consult", await ok("consult.asked", "t3", "running") === false);
  check("0113: Tier-3 answers a consult", await ok("consult.answered", "t3", "running") === true);
  check("0113: Tier-2 may not answer a consult", await ok("consult.answered", "t2", "running") === false);
  check("0113: Tier-3 reviews a closed alert", await ok("review.verdict", "t3", "running") === true);
  check("0113: Tier-1 may not review", await ok("review.verdict", "t1", "running") === false);
  check("0113: not in the lobby", await ok("review.verdict", "t3", "lobby") === false);
  check("0113: 0112 rules unchanged", await ok("t3.scan", "t3", "running") === true && await ok("t3.scan", "t2", "running") === false);
}

group("0114 — early containment with a missed host brings the attacker back");
{
  const mk = async (difficulty) => {
    const ts = (await one(`insert into public.team_sessions (org_id, company_id, status, difficulty, started_at) values ($1, 'nexacorp', 'running', $2, now() - interval '10 minutes') returning id`, [INTERNAL, difficulty])).id;
    let seq = 0;
    const ev = (type, actor, payload) => q(`insert into public.session_events (session_id, seq, actor_id, type, payload) values ($1,$2,$3,$4,$5)`, [ts, ++seq, actor, type, JSON.stringify(payload)]);
    const inj = (host, verdict, n) => q(`insert into public.session_injects (session_id, due_offset_ms, channel, body, expected_action, status) values ($1, $2, 'feed', $3, $4, 'fired')`,
      [ts, n * 1000, JSON.stringify({ id: `f${n}`, hostname: host, description: "x" }), JSON.stringify({ expected_verdict: verdict, incident_id: "i1" })]);
    await inj("WS-1.corp.local", "tp", 1); await inj("WS-2", "tp", 2); await inj("WS-2", "tp", 3); await inj("WS-9", "benign", 4);
    return { ts, ev };
  };
  const rc = async (ts) => (await q(`select body->>'id' id, body->>'hostname' host, expected_action->>'recompromise' rc, status from public.session_injects where session_id = $1 and expected_action ? 'recompromise'`, [ts])).rows;

  const a = await mk("medium");
  await a.ev("t3.scope.entity", iStu, { entity: "WS-1", state: "confirmed" });
  await a.ev("edr.host_isolated", null, { host: "WS-1" });
  const r1 = await rc(a.ts);
  check("0114: isolating with WS-2 missed queues a return from WS-2", r1.length === 1 && r1[0].rc === "ws-2" && r1[0].status === "pending" && r1[0].host === "WS-2" && r1[0].id.endsWith("-rc"), JSON.stringify(r1));
  await a.ev("edr.host_isolated", null, { host: "WS-1" });
  check("0114: at most once per session", (await rc(a.ts)).length === 1);

  const b = await mk("medium");
  await b.ev("t3.scope.entity", iStu, { entity: "WS-1", state: "confirmed" });
  await b.ev("forensic.finding", iStu, { kind: "host_status", host: "ws-2", status: "compromised" });
  await b.ev("edr.host_isolated", null, { host: "WS-1" });
  check("0114: a complete scope blocks the return", (await rc(b.ts)).length === 0);

  const c = await mk("medium");
  await c.ev("t3.scope.entity", iStu, { entity: "WS-2", state: "confirmed" });
  await c.ev("t3.scope.entity", iStu, { entity: "WS-2", state: "cleared" });
  await c.ev("edr.host_isolated", null, { host: "WS-1" });
  check("0114: the latest register state counts (cleared is not confirmed)", (await rc(c.ts)).length === 1);

  const d = await mk("easy");
  await d.ev("edr.host_isolated", null, { host: "WS-1" });
  check("0114: easy sessions never bring the attacker back", (await rc(d.ts)).length === 0);
}

group("0115 — Tier-3 close-out");
{
  const ok = async (t, r, st) => (await one(`select public.session_action_allowed($1,$2,$3) v`, [t, r, st])).v;
  check("0115: Tier-3 sends a close-out while running", await ok("t3.closeout", "t3", "running") === true);
  check("0115: Tier-2 may not", await ok("t3.closeout", "t2", "running") === false);
  check("0115: not in the lobby", await ok("t3.closeout", "t3", "lobby") === false);
  check("0115: 0113 rules unchanged", await ok("consult.asked", "t2", "running") === true && await ok("review.verdict", "t3", "running") === true);
}

group("0111 — studied Lesson Library lessons (Recommended Tracks)");
{
  const orgA = await makeOrg("Reads A", 10);
  const orgB = await makeOrg("Reads B", 10);
  const u = await signup("reader1@x.io", HARNESS);
  const other = await signup("reader2@x.io", HARNESS);
  const mark = (uid, org, lesson, on) => q(`select public.set_library_read($1,$2,$3,$4)`, [uid, org, lesson, on]);
  const count = async (uid, org) => (await one(`select count(*)::int n from public.library_reads where user_id=$1 and org_id is not distinct from $2`, [uid, org])).n;
  await mark(u, orgA, "local-lesson-4", true);
  await mark(u, orgA, "local-lesson-4", true);
  check("0111: marking twice keeps one row", await count(u, orgA) === 1);
  await mark(u, null, "local-lesson-4", true);
  await mark(u, null, "local-lesson-4", true);
  check("0111: no-organisation marks are unique too", await count(u, null) === 1);
  check("0111: another organisation starts empty", await count(u, orgB) === 0);
  await mark(other, orgA, "local-lesson-5", true);
  await mark(u, orgA, "local-lesson-4", false);
  check("0111: unmarking removes only that organisation's row", await count(u, orgA) === 0 && await count(u, null) === 1);
  const seen = await asUser(other, async () => (await q(`select user_id from public.library_reads`)).rows);
  check("0111: a learner reads only their own rows (RLS)", seen.length === 1 && seen.every(r => r.user_id === other), `${seen.length} rows`);
  const direct = await asUser(other, async () => { try { await q(`insert into public.library_reads (user_id, lesson_id) values ($1, 'x')`, [other]); return null; } catch (e) { return e.message; } });
  check("0111: learners cannot write the table directly", direct !== null, direct ?? "inserted");
  const rpc = await asUser(other, async () => { try { await q(`select public.set_library_read($1, null, 'x', true)`, [other]); return null; } catch (e) { return e.message; } });
  check("0111: learners cannot call set_library_read (server only)", rpc !== null, rpc ?? "called");
  let bad = null; try { await mark(u, orgA, "", true); } catch (e) { bad = e.message; }
  check("0111: an empty lesson id is refused", /invalid lesson/.test(bad ?? ""), bad ?? "accepted");
}

group("0123 — presence: when a learner was really last on the platform");
{
  const orgA = await makeOrg("Presence A", 10);
  const u = await signup("present1@x.io", HARNESS);
  const other = await signup("present2@x.io", HARNESS);
  const beat = (uid, org, sec) => q(`select public.record_presence($1,$2,$3)`, [uid, org, sec]);
  const row = (uid, org) => one(`select visits, active_seconds from public.user_presence_days where user_id=$1 and org_id is not distinct from $2`, [uid, org]);
  await beat(u, orgA, 0);
  await beat(u, orgA, 60);
  await beat(u, orgA, 9999);
  const r1 = await row(u, orgA);
  check("0123: beats on one day keep one row, one visit", r1?.visits === 1, JSON.stringify(r1));
  check("0123: a beat is capped at 120 seconds", r1?.active_seconds === 180, String(r1?.active_seconds));
  await q(`update public.user_presence_days set last_seen_at = now() - interval '45 minutes' where user_id=$1`, [u]);
  await beat(u, orgA, 30);
  check("0123: a return after 30 minutes away is a new visit", (await row(u, orgA))?.visits === 2);
  await beat(u, null, 10);
  await beat(u, null, 10);
  check("0123: no-organisation presence is its own single row", (await row(u, null))?.active_seconds === 20 && (await row(u, orgA))?.active_seconds === 210);
  await beat(other, orgA, 5);
  const seen = await asUser(other, async () => (await q(`select user_id from public.user_presence_days`)).rows);
  check("0123: a learner reads only their own rows (RLS)", seen.length === 1 && seen.every(r => r.user_id === other), `${seen.length} rows`);
  const direct = await asUser(other, async () => { try { await q(`update public.user_presence_days set active_seconds = 80000 where user_id=$1`, [other]); return null; } catch (e) { return e.message; } });
  check("0123: learners cannot write the table directly", direct !== null, direct ?? "updated");
  const rpc = await asUser(other, async () => { try { await q(`select public.record_presence($1, null, 60)`, [other]); return null; } catch (e) { return e.message; } });
  check("0123: learners cannot call record_presence (server only)", rpc !== null, rpc ?? "called");
  const peek = await asUser(other, async () => { try { await q(`select * from public.org_member_last_seen($1)`, [okOrg]); return null; } catch (e) { return e.message; } });
  check("0123: learners cannot call org_member_last_seen (server only)", peek !== null, peek ?? "called");
  // Password typed 8 days ago, the same session renewed 2 days ago: the renewal is what counts.
  await q(`update auth.users set last_sign_in_at = now() - interval '8 days' where id=$1`, [okU]);
  await q(`insert into auth.sessions (user_id, created_at, updated_at) values ($1, now() - interval '8 days', now() - interval '2 days')`, [okU]);
  const ls = (await q(`select * from public.org_member_last_seen($1)`, [okOrg])).rows;
  const mine = ls.find(r => r.user_id === okU);
  check("0123: last session renewal is later than the last password sign-in", !!mine && new Date(mine.last_session_at) - new Date(mine.last_sign_in_at) > 5 * 86_400_000, JSON.stringify(mine));
  check("0123: only that organisation's members are returned", ls.length >= 1 && !ls.some(r => r.user_id === u), `${ls.length} rows`);
}

console.log(`\n${"═".repeat(64)}`);
if (fail === 0) console.log(`\x1b[32m✅ BACKEND E2E: ALL ${pass} CHECKS PASSED\x1b[0m`);
else { console.log(`\x1b[31m❌ BACKEND E2E: ${fail} FAILURE(S), ${pass} passed\x1b[0m`); failures.forEach(f => console.log("   - " + f)); }
process.exit(fail === 0 ? 0 : 1);
