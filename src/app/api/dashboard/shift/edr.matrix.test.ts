// The solo EDR is one product with the feed (Tal, 2026-12-01: "the EDR event must match the event"; "an EDR alert
// must be backed by logs in the SIEM"). Over the 45-training matrix (5 companies x 3 levels x 3 seeds, guest
// trainings through the real routes) and every solo story:
//  - every endpoint detection the feed releases is viewable in the EDR within one poll (its host, its process),
//    and so is every host with endpoint rows;
//  - every process the EDR shows equals the feed row it came from (pid, parent, image path, command line, hash,
//    user, time to the second on the trainee's clock), and the record the feed renders prints the same pid;
//  - every endpoint detection is backed by SIEM rows released at or before it (its process start, the file,
//    remote endpoint and registry value it names, with equal key fields);
//  - no EDR response carries a verdict, a note, a payload, the story's title or id, or an answer field;
//  - the "new EDR detections" count counts every detection that arrives after the console was opened;
//  - the decision is graded on the server per host: the attack's host against the attack, any other host benign.
import { describe, it, expect, vi } from "vitest";

vi.mock("@/lib/auth/apiGuard", () => ({ getAuthedUser: vi.fn(async () => null) }));
process.env.DASHBOARD_SHIFT_SECRET = process.env.DASHBOARD_SHIFT_SECRET ?? "edr-matrix-secret-0123456789";

const edr = await import("./[id]/edr/route");
const { encodeGuestToken, decodeGuestToken } = await import("@/lib/dashboard/shiftToken");
const { SHIFT_ENGINE } = await import("@/lib/dashboard/shiftTimeline");
const { guestPlan, timelineOf } = await import("@/lib/dashboard/shiftRuntime");
const { toWire } = await import("@/lib/dashboard/feedWire");
const { SHIFT_T0 } = await import("@/lib/dashboard/shiftTimeline");
const { ledgerClear } = await import("@/lib/dashboard/guestLedger");
const { soloCandidates } = await import("@/lib/dashboard/soloShift");
const { edrDetectionSupport } = await import("@/lib/edr/hostView");
const { isEdrAlert, isEndpointDetection, isEndpointRow, hostKey, newEndpointDetections, seenEndpointDetections } = await import("@/lib/edr/endpointRows");
const { isEdrAlertRow } = await import("@/lib/edr/processStart");
const { recordFacts } = await import("@/lib/edr/consoleAgreement.testkit");
const { TRUTH_KEYS } = await import("@/app/(app)/dashboard/wireRow");
type WireRow = import("@/app/(app)/dashboard/wireRow").WireRow;
type Inv = import("@/lib/edr/investigations").EdrInvestigation;
type Timeline = import("@/lib/dashboard/shiftTimeline").Timeline;

const COMPANIES = ["nexacorp", "rocketstack", "medcore", "globallogis", "quantumbank"];
const LEVELS = ["easy", "medium", "hard"] as const;
const T0 = Date.parse("2026-12-01T08:00:00Z");
const END = 30 * 60_000;
const TZ = "Asia/Jerusalem";
const clock = (ts: string) => new Date(Date.parse(ts)).toLocaleTimeString("en-GB", { hour12: false, timeZone: TZ });
const account = (u: string) => u.split("\\").pop()!.split("@")[0].toLowerCase();

interface Training { name: string; token: string; tl: Timeline; company: string; wire: Map<string, WireRow> }
function trainings(): Training[] {
  const out: Training[] = [];
  for (const c of COMPANIES) for (const d of LEVELS) for (const seed of [1, 2, 3]) {
    const token = encodeGuestToken({ v: 1, ev: SHIFT_ENGINE, c, d, s: `edr-matrix-${c}-${d}-${seed}`, t: T0, deals: [{ at: 0 }] });
    const tl = timelineOf(guestPlan(decodeGuestToken(token, T0)!), null);
    // No pause: the rows channel sends every row with the offset start - T0.
    const wire = new Map(tl.rows.map(r => [r.key, toWire(r, c, T0 - SHIFT_T0)]));
    out.push({ name: `${c}/${d}/${seed}`, token, tl, company: c, wire });
  }
  return out;
}
const gp = { params: Promise.resolve({ id: "guest" }) };
async function getEdr(t: Training, elapsed: number, host?: string): Promise<{ raw: string; body: { investigation: Inv | null; investigations: Inv[]; hosts: { name: string }[]; focus: string | null } }> {
  vi.setSystemTime(T0 + elapsed);
  const r = await edr.GET(new Request(`https://x?elapsed=${elapsed}&tz=${encodeURIComponent(TZ)}${host ? `&host=${encodeURIComponent(host)}` : ""}`, { headers: { "x-shift-token": t.token } }), gp);
  const raw = await r.text();
  return { raw, body: JSON.parse(raw) };
}
const released = (t: Training, elapsed: number) => t.tl.rows.filter(r => r.releaseAt <= elapsed);

describe("EDR = feed, over the 45-training matrix", () => {
  vi.useFakeTimers({ toFake: ["Date"] });
  ledgerClear();
  const all = trainings();

  it("every endpoint detection is viewable within one poll, and every host with endpoint rows has a view", async () => {
    let detections = 0, viewable = 0, hosts = 0, hostViews = 0, noise = 0;
    const misses: string[] = [];
    for (const t of all) {
      for (const r of released(t, END)) {
        const w = t.wire.get(r.key)!;
        if (r.mirror || !isEndpointDetection(w)) continue;
        detections++;
        if (r.story === null) noise++;
        // One poll: the page asks at the elapsed time the row arrived.
        const { body } = await getEdr(t, r.releaseAt, w.hostname!);
        const inv = body.investigation;
        const ok = !!inv && hostKey(inv.host.name) === hostKey(w.hostname) && body.investigations.some(i => i.id === inv.id)
          && (typeof w.process?.pid !== "number" || inv.processes.some(p => p.pid === w.process!.pid) || inv.processes.length === 0);
        if (ok) viewable++; else misses.push(`${t.name} ${w.hostname} ${w.source}/${w.event_type}`);
      }
      const { body } = await getEdr(t, END);
      const want = new Set(released(t, END).map(r => t.wire.get(r.key)!).filter(isEndpointRow).map(w => hostKey(w.hostname)));
      hosts += want.size;
      for (const h of want) if (body.investigations.some(i => hostKey(i.host.name) === h)) hostViews++; else misses.push(`${t.name} host ${h} has no view`);
    }
    expect(detections).toBeGreaterThan(40);
    expect(noise, "benign EDR alerts reach the noise").toBeGreaterThan(20);
    expect(misses).toEqual([]);
    expect(viewable).toBe(detections);
    expect(hostViews).toBe(hosts);
  }, 1_800_000);

  it("every process and timeline line the EDR shows equals its feed row, on the trainee's clock", async () => {
    const bad: string[] = [];
    let compared = 0;
    for (const t of all) {
      const { body } = await getEdr(t, END);
      const rows = released(t, END).map(r => t.wire.get(r.key)!);
      const shownClocks = new Set(rows.map(w => clock(w.ts)));
      for (const inv of body.investigations) {
        const onHost = rows.filter(w => hostKey(w.hostname) === hostKey(inv.host.name));
        for (const line of inv.timeline) if (!shownClocks.has(line.at)) bad.push(`${t.name} ${inv.host.name} timeline ${line.at} is no feed time`);
        for (const p of inv.processes) {
          if (p.startedAt === "-") continue;
          const own = onHost.filter(w => w.process?.pid === p.pid).sort((a, b) => a.ts.localeCompare(b.ts));
          if (!own.length) continue;
          compared++;
          const f = own[0], fp = f.process!;
          const where = `${t.name} ${inv.host.name} ${p.name}(${p.pid})`;
          if (p.startedAt !== clock(f.ts)) bad.push(`${where}: started ${p.startedAt}, feed ${clock(f.ts)}`);
          if (fp.parent_pid != null && p.ppid !== fp.parent_pid) bad.push(`${where}: ppid ${p.ppid}, feed ${fp.parent_pid}`);
          if (fp.cmdline && p.cmdline !== fp.cmdline) bad.push(`${where}: cmdline differs`);
          if (fp.hash?.sha256 && p.sha256 !== fp.hash.sha256) bad.push(`${where}: sha256 differs`);
          if (fp.path && p.path.toLowerCase() !== fp.path.toLowerCase()) bad.push(`${where}: path ${p.path}, feed ${fp.path}`);
          if (fp.user && account(p.user) !== account(fp.user)) bad.push(`${where}: user ${p.user}, feed ${fp.user}`);
          // The record the feed renders for its start prints the same pid.
          const facts = recordFacts(f.native?.log);
          if (facts.pids.size && !facts.pids.has(p.pid) && /process_create|linux_execve/.test(f.event_type)) bad.push(`${where}: native record prints ${[...facts.pids].join(",")}`);
        }
      }
    }
    expect(compared).toBeGreaterThan(200);
    expect(bad).toEqual([]);
  }, 1_800_000);

  it("no EDR response carries a verdict, a note, a payload, the story or an answer field", async () => {
    for (const t of all) {
      for (const el of [END / 3, END]) {
        const { raw, body } = await getEdr(t, el);
        for (const inv of body.investigations) {
          expect(inv.processes.every(p => p.verdict === "benign" && !p.note), `${t.name} ${inv.host.name}`).toBe(true);
          expect(inv.answer).toEqual({ pid: -1, explanation: "" });
          expect(inv.iocTruth ?? null).toBeNull();
        }
        for (const st of t.tl.stories) {
          expect(raw.includes(st.id), `${t.name}: story id`).toBe(false);
          if (st.title.length > 12) expect(raw.includes(st.title), `${t.name}: story title`).toBe(false);
        }
        for (const k of TRUTH_KEYS) expect(raw.includes(`"${k}":`), `${t.name}: ${k}`).toBe(false);
      }
    }
  }, 1_800_000);

  it("the new-detections count counts every detection that arrives after the console was opened", () => {
    let missed = 0, counted = 0;
    for (const t of all) {
      const feed: WireRow[] = [];
      // The page holds the feed sorted by event time (mergeByTime): rows arrive with back-dated times.
      const byTime = () => feed.slice().sort((a, b) => a.ts.localeCompare(b.ts));
      let seen = new Set<string>();
      let k = 0;
      for (const r of t.tl.rows.filter(x => x.releaseAt <= END)) {
        const w = t.wire.get(r.key)!;
        if (k++ % 37 === 0) seen = seenEndpointDetections(byTime());       // the analyst opens the console now and then
        const before = newEndpointDetections(byTime(), seen);
        feed.push(w);
        const after = newEndpointDetections(byTime(), seen);
        if (isEdrAlert(w)) { counted++; if (after !== before + 1) missed++; }
        else if (after !== before) missed++;          // CODE-305: a SIEM-rule detection is not an EDR alert
      }
    }
    expect(counted).toBeGreaterThan(40);
    expect(missed).toBe(0);
  });
});

/**
 * Story rows the native engine cannot render yet (a feed row with no product record): may only shrink.
 * Sophos Intercept X for Linux has no process-event module (the linux-privesc-suid detection on SRV-GL-LINUX01).
 */
const KNOWN_NO_NATIVE = new Set(["globallogis/Sophos Intercept X/process_create/sh"]);

describe("every endpoint detection is backed by SIEM rows released at or before it", () => {
  const check = (name: string, tl: Timeline, company: string, bad: string[]) => {
    const rows = tl.rows.filter(r => r.releaseAt <= END).map(r => ({ row: toWire(r, company, 0), releasedAt: r.releaseAt }));
    for (const x of edrDetectionSupport(rows)) for (const m of x.missing) bad.push(`${name} ${x.label}: ${m}`);
    // The EDR's own alert names its facts: the host, and a technique or the process / file it fired on (an AV
    // verdict on a file names its hash, not a technique), in the typed row or in the record the feed renders.
    for (const { row } of rows) {
      if (!isEdrAlertRow(row) || !row.is_detection) continue;
      const facts = recordFacts(row.native?.log);
      const named = !!row.mitre_technique || !!row.process?.name || !!row.file?.sha256 || facts.cmdlines.size > 0 || facts.sha256.size > 0;
      if (!row.hostname || !named) bad.push(`${name} ${row.id}: an EDR alert that names neither host nor what it fired on`);
      if (!row.native && !KNOWN_NO_NATIVE.has(`${company}/${row.vendor}/${row.event_type}/${row.process?.name ?? ""}`)) bad.push(`${name} ${row.hostname} ${row.event_type}: no native record`);
    }
  };
  it("the 45-training matrix", () => {
    const bad: string[] = [];
    for (const c of COMPANIES) for (const d of LEVELS) for (const seed of [1, 2, 3]) {
      const tl = timelineOf(guestPlan({ v: 1, c, d, s: `edr-matrix-${c}-${d}-${seed}`, t: T0, deals: [{ at: 0 }] }), null);
      check(`${c}/${d}/${seed}`, tl, c, bad);
    }
    expect(bad).toEqual([]);
  }, 900_000);
  it("every solo story at every company it runs at", () => {
    const bad: string[] = [];
    for (const c of COMPANIES) {
      const seen = new Set<string>();
      for (const d of LEVELS) for (const st of soloCandidates(c, d)) {
        if (seen.has(st.id)) continue;
        seen.add(st.id);
        const tl = timelineOf({ company: c, difficulty: d, seed: `edr-backing-${c}-${st.id}`, stories: [{ storyId: st.id, seed: `s-${st.id}`, dealAt: 0, startAt: 150_000 }] }, null);
        check(`${c}/${st.id}`, tl, c, bad);
      }
    }
    expect(bad).toEqual([]);
  }, 1_800_000);
});

describe("CODE-301: an EDR call is recorded once per host and reviewed only at the report or the end", () => {
  it("POST says only 'recorded', a second call is refused (new or old token), and the end reviews every call", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    ledgerClear();
    let attackHosts = 0, noiseHosts = 0;
    const endRoute = (await import("./[id]/end/route")).POST;
    for (const t of trainings()) {
      const el = END;
      const { body } = await getEdr(t, el);
      const rows = released(t, el);
      let token = t.token;
      const calls: { host: string; attacked: boolean; choice: number }[] = [];
      for (const inv of body.investigations.slice(0, 6)) {
        const attacked = rows.some(r => r.story !== null && r.attack && !r.mirror && hostKey(r.event.hostname) === hostKey(inv.host.name));
        const choice = calls.length % 2 ? -1 : -2;
        vi.setSystemTime(T0 + el);
        const post = (tok: string, c: number) => edr.POST(new Request("https://x", { method: "POST", headers: { "x-shift-token": tok }, body: JSON.stringify({ choice: c, elapsed: el, host: inv.host.name }) }), gp);
        const first = await post(token, choice);
        expect(first.status).toBe(200);
        const fb = await first.json() as Record<string, unknown>;
        expect(Object.keys(fb).sort(), `${t.name} ${inv.host.name}`).toEqual(["recorded", "token"]);
        const before = token;
        token = fb.token as string;
        expect((await post(token, -1)).status).toBe(409);
        // The token from before the call is refused too (the in-process ledger keeps the call).
        expect((await post(before, -1)).status).toBe(409);
        calls.push({ host: inv.host.name, attacked, choice });
      }
      vi.setSystemTime(T0 + el + 1_000);
      const e = await endRoute(new Request("https://x", { method: "POST", headers: { "x-shift-token": token }, body: JSON.stringify({ elapsed: el }) }), gp);
      const review = ((await e.json()) as { facts: { edrReview: { host: string; correct: boolean; call: string; payload: { pid: number } | null }[] } }).facts.edrReview;
      expect(review.map(r => r.host)).toEqual(calls.map(c => c.host));
      for (const [i, c] of calls.entries()) {
        const r = review[i], where = `${t.name} ${c.host}`;
        // A host with a payload on it: containing it is right, resolving it is not. A host the attack never ran a
        // process on (noise, or the target of a brute force): resolving it is right, containing it is not.
        if (r.payload) { attackHosts++; expect(c.attacked, where).toBe(true); expect(r.correct, where).toBe(c.choice === -2); }
        else { if (!c.attacked) noiseHosts++; expect(r.correct, where).toBe(c.choice === -1); }
      }
    }
    expect(attackHosts).toBeGreaterThan(5);
    expect(noiseHosts).toBeGreaterThan(50);
  }, 1_800_000);
});

describe("CODE-302: severity does not separate attack EDR alerts from benign ones", () => {
  it("every severity an attack EDR alert has, a benign one has too, over the 45 trainings", () => {
    const attack = new Map<string, number>(), noise = new Map<string, number>();
    for (const c of COMPANIES) for (const d of LEVELS) for (const seed of [1, 2, 3]) {
      const tl = timelineOf(guestPlan({ v: 1, c, d, s: `edr-matrix-${c}-${d}-${seed}`, t: T0, deals: [{ at: 0 }] }), null);
      for (const r of tl.rows) {
        if (r.mirror || r.releaseAt > END) continue;
        const w = toWire(r, c, 0);
        if (!isEdrAlert(w)) continue;
        const m = r.story === null ? noise : attack;
        const sev = w.severity ?? "none"; m.set(sev, (m.get(sev) ?? 0) + 1);
      }
    }
    const attackOnly = [...attack.keys()].filter(s => !noise.has(s));
    expect(attackOnly, `attack ${JSON.stringify([...attack])} noise ${JSON.stringify([...noise])}`).toEqual([]);
    expect(noise.get("high") ?? 0).toBeGreaterThan(5);
  }, 900_000);
});
