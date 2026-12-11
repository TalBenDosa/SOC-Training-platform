// Phishing XP (migration 0156), DB level, in PGlite: clients cannot write
// phishing_progress or call record_phishing_attempt; the server path credits the
// FIRST attempt's XP once; later attempts count but never change the XP.
//
// Run: node scripts/test-phishing-xp-db.mjs   (no Docker / Supabase needed)
import { randomUUID } from "node:crypto";
import { freshDb, asUser } from "./lib/pgliteHarness.mjs";

let pass = 0, fail = 0;
function check(name, cond, extra = "") {
  if (cond) pass++; else fail++;
  console.log(`  ${cond ? "ok  " : "FAIL"} ${name}${extra ? `  (${extra})` : ""}`);
}
async function denied(db, uid, sql) {
  try { await asUser(db, uid, () => db.query(sql)); return false; }
  catch (e) { return /permission denied|violates row-level security/i.test(String(e.message)); }
}

const { db, q, one, failed } = await freshDb({ stopOnError: false });
const mine = failed.filter(f => f.startsWith("0156"));
check("0156 applies cleanly", mine.length === 0, mine.join("; "));

// Closed signup: learners join through a class code (the real path).
const org = randomUUID();
await q(`insert into public.organizations (id,name,slug,seat_limit,status,starts_at) values ($1,'Phish College','phish-college',100,'active',now())`, [org]);
await q(`insert into public.org_codes (org_id, code, expires_at) values ($1,'PHISH001', now() + interval '1 day')`, [org]);
const uid = randomUUID();
await q(`insert into auth.users (id,email,raw_user_meta_data) values ($1,'learner@phish.test','{"org_code":"PHISH001","full_name":"Lea Rner"}')`, [uid]);
const xpOf = async () => Number((await one(`select xp from public.profiles where id=$1`, [uid]))?.xp ?? NaN);
const start = await xpOf();
check("profile exists", Number.isFinite(start), `xp=${start}`);

check("client INSERT phishing_progress denied", await denied(db, uid, `insert into public.phishing_progress (user_id, case_id, first_score, xp_earned, best_score, last_score) values ('${uid}','c',100,1000,100,100)`));
check("client cannot call record_phishing_attempt", await denied(db, uid, `select * from public.record_phishing_attempt('${uid}','c',null,100,100)`));

await q(`set role service_role`);
const a = await one(`select * from public.record_phishing_attempt($1,'case-a',null,40,20)`, [uid]);
check("first attempt is first", a.first_attempt === true);
check("first attempt XP recorded", a.xp_earned === 20 && a.first_score === 40);
check("profiles.xp rose by the first attempt's XP", (await xpOf()) === start + 20, `xp=${await xpOf()}`);
const b = await one(`select * from public.record_phishing_attempt($1,'case-a',null,95,48)`, [uid]);
check("second attempt is not first", b.first_attempt === false && b.attempts === 2);
check("second attempt does not change XP or first score", b.xp_earned === 20 && b.first_score === 40);
check("profiles.xp unchanged by the second attempt", (await xpOf()) === start + 20);
const row = await one(`select best_score, last_score from public.phishing_progress where user_id=$1 and case_id='case-a'`, [uid]);
check("best and last kept", row.best_score === 95 && row.last_score === 95);
const c = await one(`select * from public.record_phishing_attempt($1,'case-b',null,250,5000)`, [uid]);
check("score and XP are clamped", c.first_score === 100 && c.xp_earned === 1000);
await q(`reset role`);

check("learner reads own rows", (await asUser(db, uid, () => db.query(`select count(*)::int as n from public.phishing_progress`))).rows[0].n === 2);
const other = randomUUID();
await q(`insert into auth.users (id,email,raw_user_meta_data) values ($1,'other@phish.test','{"org_code":"PHISH001","full_name":"Oth Er"}')`, [other]);
check("another learner reads none of them", (await asUser(db, other, () => db.query(`select count(*)::int as n from public.phishing_progress`))).rows[0].n === 0);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
