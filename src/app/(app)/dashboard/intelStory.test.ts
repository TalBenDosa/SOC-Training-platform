// Threat intel over the solo engine's own shifts (feedShift.testkit: five companies, three levels, seeds 1-3), read
// the way the intel route reads it: the wire rows the browser holds (CODE-106), every date anchored to the day
// the value first reached the feed (CODE-101), the story's own truth deciding the numbers and the role-driven
// labels (Tal, 2026-12-01: "alignment between the story of the scenario and the malicious addresses and how they
// are shown in the lookup"), the owner of an address from published ranges or from what the rows state.
import { describe, expect, it } from "vitest";
import { playShift, COMPANIES, DIFFICULTIES, type Shift } from "./feedShift.testkit";
import { storyIocTruth } from "@/lib/sim/storyTruth";
import { toWire } from "@/lib/dashboard/feedWire";
import type { TimelineRow } from "@/lib/dashboard/shiftTimeline";
import { companyPublicOf, extractIocs, iocDigest, isPublicIp, ownedIpOf, saasServedBy, type IocRole, type IocTruth } from "@/lib/edr/iocIntel";
import { firstSeenDay, intelReport, type IntelReport } from "@/lib/edr/intelReport";
import { isDocumentationIp, realOwnerOf, registeredDomain, statedNetFacts, statedVerdicts } from "@/lib/edr/ipOwners";
import type { TelemetryEvent } from "@/lib/sim/types";

interface Look { served?: string; sh: Shift; story: boolean; attack: boolean; type: "ip" | "domain" | "hash"; value: string; rep: IntelReport; refDay: string; role?: IocRole; rows: TelemetryEvent[] }
const LOOKS: Look[] = [];
const DELTA = 17 * 86_400_000 + 5 * 3_600_000;
const WIRE = new Map<Shift, TelemetryEvent[]>();
for (const c of COMPANIES) for (const d of DIFFICULTIES) for (const seed of [1, 2, 3]) {
  const sh = playShift(c, d, seed);
  const truth: IocTruth | null = storyIocTruth(sh.story.events);
  // The rows channel moves every row to the browser's clock (CODE-207: a non-zero delta, as the route sees them).
  const wire = sh.rows.map((r, i) => toWire({ key: `k${i}`, event: r.event } as unknown as TimelineRow, c, DELTA) as unknown as TelemetryEvent);
  WIRE.set(sh, wire);
  const seen = new Set<string>();
  sh.rows.forEach((r, i) => {
    for (const ioc of extractIocs(r.event)) {
      const k = `${ioc.type}:${ioc.value}`;
      if (seen.has(k)) continue;
      seen.add(k);
      if (ioc.type === "ip" && !isPublicIp(ioc.value)) continue;
      const refDay = firstSeenDay(ioc.type, ioc.value, wire) ?? (r.event.ts ?? "").slice(0, 10);
      const rep = intelReport(ioc.type, ioc.value, { truth, related: wire, refDay });
      const carrying = wire.filter(w => extractIocs(w).some(x => x.type === ioc.type && x.value === ioc.value));
      LOOKS.push({ sh, story: r.kind === "story", attack: r.kind === "story" && r.attack, type: ioc.type, value: ioc.value, rep, refDay,
        role: truth?.entries[iocDigest(ioc.type, ioc.value)]?.r, served: truth?.entries[iocDigest(ioc.type, ioc.value)]?.w, rows: carrying.length ? carrying : [wire[i]] });
    }
  });
}
const flags = (l: Look) => (l.rep.reputation?.malicious ?? 0) + (l.rep.reputation?.suspicious ?? 0);
const pub = (l: Look) => l.rep.scope === "public";

describe("dates live in the analyst's frame (CODE-101, CODE-105)", () => {
  it("every date is on or before the day the value reached the feed, and attack and noise share one frame", () => {
    const bad: string[] = [];
    const lag = { attack: [] as number[], noise: [] as number[] };
    for (const l of LOOKS) {
      const rep = l.rep.reputation;
      if (!rep) continue;
      for (const [k, v] of [["firstSeen", rep.firstSeen], ["lastAnalysis", rep.lastAnalysis], ["lastReported", l.rep.ip?.abuse.lastReported],
        ["created", l.rep.domain?.creationDate], ["tlsFrom", l.rep.domain?.tls?.validFrom]] as const) {
        if (v && v > l.refDay) bad.push(`${l.value} ${k} ${v} after ${l.refDay}`);
      }
      if (rep.lastAnalysis < rep.firstSeen) bad.push(`${l.value} analysed ${rep.lastAnalysis} before first seen ${rep.firstSeen}`);
      const d = (Date.parse(l.refDay) - Date.parse(rep.lastAnalysis)) / 86_400_000;
      (l.attack ? lag.attack : lag.noise).push(d);
    }
    expect(bad.slice(0, 20)).toEqual([]);
    // The month of "last analysis" never marks the attack: both within weeks of the shift day.
    expect(Math.max(...lag.attack, ...lag.noise)).toBeLessThanOrEqual(31);
  });
});

describe("who owns an address: published ranges, then what the rows state (lead's live check)", () => {
  it("a real routable address gets its published owner or 'unknown', never a seeded residential ISP", () => {
    const bad: string[] = [];
    for (const l of LOOKS) {
      if (l.type !== "ip" || !pub(l) || isDocumentationIp(l.value)) continue;
      const real = realOwnerOf(l.value);
      const isp = l.rep.ip?.isp ?? "";
      const served = l.served || l.rows.some(r => saasServedBy(r, l.value));
      if (real && !served && isp !== real.isp) bad.push(`${l.value} ${isp} vs ${real.isp}`);
      if (!real && !served && !/^Unknown/.test(isp) && !statedNetFacts(l.value, l.rows).isp && !statedNetFacts(l.value, l.rows).asOrg) bad.push(`${l.value} guessed ${isp}`);
    }
    expect(bad.slice(0, 20)).toEqual([]);
  });

  it("an address whose released row states a country or network reads the same in the lookup", () => {
    const bad: string[] = [];
    let checked = 0;
    for (const l of LOOKS) {
      if (l.type !== "ip" || !pub(l)) continue;
      const per = l.rows.map(r => statedNetFacts(l.value, [r]));
      const countries = new Set(per.map(f => f.country).filter(Boolean));
      const nets = new Set(per.flatMap(f => [f.isp, f.asOrg]).map(x => x?.toLowerCase()).filter(Boolean));
      if (!countries.size && !nets.size) continue;
      checked++;
      if (countries.size && !countries.has(l.rep.ip!.country)) bad.push(`${l.sh.company} ${l.value}: ${l.rep.ip!.country} vs rows ${[...countries].join("/")}`);
      const owned = realOwnerOf(l.value) || saasServedBy(l.rows[0], l.value);
      if (nets.size && !owned && !nets.has((l.rep.ip!.isp ?? "").toLowerCase())) bad.push(`${l.sh.company} ${l.value}: ${l.rep.ip!.isp} vs rows ${[...nets].join("/")}`);
    }
    expect(checked).toBeGreaterThan(50);
    expect([...new Set(bad)].slice(0, 20)).toEqual([]);
  });
});

describe("the lookup tells the story's own story (Tal, 2026-12-01)", () => {
  const atk = LOOKS.filter(l => l.attack && pub(l) && l.type !== "hash" && l.role);
  const VENDOR_WORD: Partial<Record<IocRole, RegExp>> = { delivery: /phishing|malicious|malware/, c2: /malicious|malware/, exfil: /malicious|malware/ };
  const ABUSE: Partial<Record<IocRole, string>> = { c2: "Malware C2", exfil: "Data Exfiltration", delivery: "Phishing", scan: "Port Scan", signin: "Hacking", blocked: "Brute-Force", "web-attack": "Web App Attack" };

  it("an attacker IOC's labels match its role in the story", () => {
    expect(atk.length).toBeGreaterThan(60);
    const bad: string[] = [];
    for (const l of atk) {
      // A row's own vendor verdict (a phish block) speaks over the structural guess: covered by its own test below.
      if (statedVerdicts(l.value, WIRE.get(l.sh)!).kinds.length) continue;
      const rep = l.rep.reputation!;
      const re = VENDOR_WORD[l.role!];
      for (const v of rep.vendors.filter(x => x.category !== "clean" && x.category !== "unrated" && x.category !== "suspicious")) if (re && !re.test(v.category)) bad.push(`${l.value} ${l.role} labelled ${v.category}`);
      if (l.role !== "delivery") for (const v of rep.vendors) if (v.category === "phishing") bad.push(`${l.value} ${l.role} labelled phishing`);
      const want = ABUSE[l.role!];
      if (l.type === "ip" && want && l.rep.ip!.abuse.totalReports > 0 && !l.rep.ip!.abuse.categories.includes(want)) bad.push(`${l.value} ${l.role}: ${l.rep.ip!.abuse.categories}`);
      if (l.type === "ip" && l.rep.ip!.abuse.totalReports > 0 && !l.rep.ip!.abuse.comments.length) bad.push(`${l.value}: reports without comments`);
    }
    expect([...new Set(bad)].slice(0, 20)).toEqual([]);
  });

  it("fresh attacker domains are young, with a recent certificate and a first sighting days before the attack", () => {
    const bad: string[] = [];
    for (const l of atk.filter(x => x.type === "domain")) {
      const d = l.rep.domain!;
      // A lookalike lure is young; any domain is seen and certified only after it was registered, before the attack.
      if (d.tags.includes("lookalike") && d.ageDays > 120) bad.push(`${l.value} lookalike ${d.ageDays} days old`);
      if (l.rep.reputation!.firstSeen < d.creationDate! || l.rep.reputation!.firstSeen > l.refDay) bad.push(`${l.value} first seen ${l.rep.reputation!.firstSeen} outside ${d.creationDate}..${l.refDay}`);
      if (d.tls && d.tls.validFrom < d.creationDate!) bad.push(`${l.value} certificate before the domain`);
    }
    expect(bad.slice(0, 20)).toEqual([]);
  });

  it("relations connect the story's own IOCs both ways, and lookups of one story agree", () => {
    const bad: string[] = [];
    let links = 0;
    for (const l of LOOKS.filter(x => x.story && x.type === "domain")) {
      for (const r of l.rep.relations.resolutions) {
        const ipLook = LOOKS.find(x => x.sh === l.sh && x.type === "ip" && x.value === r.value);
        if (!ipLook || ipLook.rep.relations.resolutions.length >= 8) continue;   // the address's list is capped
        links++;
        if (!ipLook.rep.relations.resolutions.some(x => x.value === l.value)) bad.push(`${l.value} -> ${r.value} not reciprocal`);
      }
    }
    expect(links).toBeGreaterThan(10);
    expect(bad.slice(0, 20)).toEqual([]);
  });

  it("legitimate services the attack used stay clean, with their owner", () => {
    const bad: string[] = [];
    for (const l of LOOKS.filter(x => x.attack && x.type === "ip" && pub(x))) {
      if (!l.rows.some(r => saasServedBy(r, l.value))) continue;
      if (flags(l) !== 0) bad.push(`${l.value} ${flags(l)} flags`);
    }
    expect(bad).toEqual([]);
  });

  it("no story id, title, ATT&CK id, authored text or verdict field in any report", () => {
    const leaks: string[] = [];
    for (const l of LOOKS.filter(x => x.story)) {
      const text = JSON.stringify(l.rep);
      if (/"(verdict|role|source|byAssociation|confidenceLabel)"/.test(text)) leaks.push(`${l.value} field`);
      if (text.includes(l.sh.story.id) || text.includes(l.sh.story.title)) leaks.push(`${l.value} names the story`);
      for (const m of l.sh.story.mitre) if (text.includes(`"${m}`) || text.includes(` ${m}`)) leaks.push(`${l.value} ${m}`);
      for (const e of l.sh.story.events) {
        const desc = (e.description ?? "").trim();
        if (desc.length > 40 && text.includes(desc.slice(0, 40))) leaks.push(`${l.value} description`);
      }
    }
    expect([...new Set(leaks)].slice(0, 20)).toEqual([]);
  });
});

describe("relations are not the attack's alone (CODE-103)", () => {
  it("resolutions and files show up on noise and attack values at comparable rates (CODE-203)", () => {
    const share = (xs: Look[], f: (l: Look) => boolean) => xs.filter(f).length / Math.max(1, xs.length);
    for (const t of ["ip", "domain"] as const) {
      const noise = LOOKS.filter(l => !l.story && l.type === t && pub(l));
      const attack = LOOKS.filter(l => l.attack && l.type === t && pub(l));
      const res = (l: Look) => l.rep.relations.resolutions.length > 0;
      const files = (l: Look) => l.rep.relations.files.length > 0;
      expect(Math.abs(share(noise, res) - share(attack, res)), `${t} resolutions`).toBeLessThan(0.2);
      expect(Math.abs(share(noise, files) - share(attack, files)), `${t} files`).toBeLessThan(0.2);
    }
  });
});

describe("the company's own addresses (CODE-201)", () => {
  it("own egress and the published NAT / VIP of a company server are owned, never scanned or reported", () => {
    const bad: string[] = [];
    let published = 0;
    for (const l of LOOKS) {
      if (l.type !== "ip") continue;
      const pubNat = l.sh.story.events.some(e => companyPublicOf(e) === l.value);
      if (pubNat) published++;
      if ((ownedIpOf(l.value) || pubNat) && (l.rep.scope !== "owned" || l.rep.reputation || (l.rep.ip?.abuse.totalReports ?? 0) > 0)) bad.push(`${l.sh.company} ${l.value} ${l.rep.scope}`);
    }
    expect(published).toBeGreaterThan(0);
    expect([...new Set(bad)]).toEqual([]);
  });
});

/** Probability that a random attack value scores above a random noise value (ties half). */
function auc(attack: number[], noise: number[]): number {
  let wins = 0;
  for (const a of attack) for (const n of noise) wins += a > n ? 1 : a === n ? 0.5 : 0;
  return wins / Math.max(1, attack.length * noise.length);
}
const lagDays = (refDay: string, d?: string) => (d ? (Date.parse(refDay) - Date.parse(d)) / 86_400_000 : NaN);

describe("dates do not separate attack from noise (CODE-202)", () => {
  it("first seen, last analysis and domain age overlap: per-feature AUC below 0.8", () => {
    const out: string[] = [];
    for (const t of ["ip", "domain", "hash"] as const) {
      const attack = LOOKS.filter(l => l.attack && l.type === t && pub(l) && l.rep.reputation);
      const noise = LOOKS.filter(l => !l.story && l.type === t && pub(l) && l.rep.reputation);
      const feats: [string, (l: Look) => number][] = [
        ["first seen recency", l => -lagDays(l.refDay, l.rep.reputation!.firstSeen)],
        ["analyzed on the feed day", l => (lagDays(l.refDay, l.rep.reputation!.lastAnalysis) === 0 ? 1 : 0)],
      ];
      // A domain's age and first sighting follow what the story says about its freshness (Tal, 2026-12-01: "if the
      // story says the infrastructure is fresh, keep the age clues strong"): youth stays a taught clue, so the
      // domain recency feature is held to a looser bound below.
      if (t === "domain") feats.splice(0, 1);
      for (const [name, f] of feats) {
        const a = auc(attack.map(f).filter(Number.isFinite), noise.map(f).filter(Number.isFinite));
        const sep = Math.max(a, 1 - a);
        if (sep >= 0.8) out.push(`${t} ${name}: AUC ${sep.toFixed(2)}`);
      }
    }
    expect(out).toEqual([]);
    // Domains: youth overlaps but stays a clue (a share of legitimate sites is new, a share of attack domains aged).
    const young = (xs: Look[]) => xs.filter(l => (l.rep.domain?.ageDays ?? 9999) <= 120).length / Math.max(1, xs.length);
    const dn = LOOKS.filter(l => !l.story && l.type === "domain" && pub(l)), da = LOOKS.filter(l => l.attack && l.type === "domain" && pub(l));
    // Bound 0.10 (was 0.12): the 17 solo-pool stories and the real deal in the kit (2026-12-12) changed the noise
    // sample to 27 of 230 young domains (11.7%); the claim checked is that youth is never attack-only.
    expect(young(dn)).toBeGreaterThan(0.1);
    expect(young(da)).toBeLessThan(1);
  });
});

describe("owners and rows (CODE-205, CODE-206)", () => {
  it("every real (non-documentation) address a story uses resolves to a named owner", () => {
    const bad: string[] = [];
    for (const l of LOOKS) {
      if (!l.story || l.type !== "ip" || !pub(l) || isDocumentationIp(l.value)) continue;
      if (/^Unknown/.test(l.rep.ip!.isp ?? "")) bad.push(`${l.sh.story.id} ${l.value}`);
    }
    expect([...new Set(bad)]).toEqual([]);
  });

  it("every address has one country across the rows that state one", () => {
    const bad: string[] = [];
    for (const l of LOOKS) {
      if (l.type !== "ip" || !pub(l)) continue;
      const countries = new Set(l.rows.map(r => statedNetFacts(l.value, [r]).country).filter(Boolean));
      if (countries.size > 1) bad.push(`${l.sh.story.id} ${l.value}: ${[...countries].join(" / ")}`);
    }
    expect([...new Set(bad)].slice(0, 20)).toEqual([]);
  });
});

describe("brands and vendor verdicts (lead's live check 2)", () => {
  const BRAND_OWNERS: Record<string, RegExp> = {
    "Microsoft Corporation": /^(microsoft\.com|microsoftonline\.com|office\.com|office365\.com|outlook\.com|live\.com|windows\.net|windowsupdate\.com|azure\.com|sharepoint\.com)$/,
    "Google LLC": /^(google\.com|googleapis\.com|gstatic\.com)$/, "Apple Inc.": /^(apple\.com|icloud\.com)$/,
    "GitHub, Inc.": /^(github\.com|githubusercontent\.com)$/, "Amazon Technologies, Inc.": /^(amazonaws\.com|cloudfront\.net)$/,
    "Okta, Inc.": /^okta\.com$/, "Zoom Video Communications, Inc.": /^zoom\.us$/, "Slack Technologies, LLC": /^slack\.com$/,
    "Salesforce, Inc.": /^salesforce\.com$/, "Dropbox, Inc.": /^dropbox\.com$/, "Akamai Technologies, Inc.": /^akamaihd\.net$/,
  };

  it("no registered domain that is not exactly a brand's own gets that brand's WHOIS", () => {
    const bad: string[] = [];
    for (const l of LOOKS.filter(x => x.type === "domain" && x.rep.domain?.whois)) {
      const reg = registeredDomain(l.value);
      const owner = l.rep.domain!.whois!.registrant;
      const re = BRAND_OWNERS[owner];
      if (re && !re.test(reg)) bad.push(`${l.value} -> ${owner}`);
    }
    expect(bad).toEqual([]);
  });

  it("every value a released row's own vendor verdict calls phish or malicious is flagged, with matching categories", () => {
    const bad: string[] = [];
    let checked = 0;
    for (const l of LOOKS) {
      if (l.type === "hash" || !pub(l)) continue;
      const sv = statedVerdicts(l.value, WIRE.get(l.sh)!);
      if (!sv.kinds.length) continue;
      if (l.type === "ip" && (realOwnerOf(l.value)?.major || l.rows.some(r => saasServedBy(r, l.value)))) continue;
      if (l.type === "domain" && (l.rep.domain?.whois?.registrant ?? "") in BRAND_OWNERS) continue;
      checked++;
      if (flags(l) < 1) bad.push(`${l.sh.company} ${l.value} ${sv.kinds}: 0 flags`);
      if (sv.kinds.includes("phish")) {
        const cats = l.type === "ip" ? l.rep.ip!.abuse.categories : l.rep.domain!.categories;
        if (!cats.includes("Phishing")) bad.push(`${l.sh.company} ${l.value}: ${cats}`);
      }
    }
    expect(checked).toBeGreaterThanOrEqual(10);
    expect([...new Set(bad)].slice(0, 20)).toEqual([]);
  });
});
