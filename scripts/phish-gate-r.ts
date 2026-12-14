/**
 * Gate checks for wave R (Tal 2026-12-14: "learners must reach the verdict on their own"; round 11 found
 * help pages and Records that state the rule outright, so one comparison decided). Called by validate-phishing.ts.
 * The practice case (how-it-works) is exempt, as for G69 and G70.
 *
 *  G75  help pages, Records and earlier mail describe; they do not rule. No text in a Records field, a URL tool
 *       note (help pages, release notes, sandbox notes) or an earlier message in Mail search states an absolute
 *       rule a learner can hold one line against: "never asks / sends / texts", "always sign in at",
 *       "only on / from / at / after / when", "<domain> only", "the only charge / way / address", "carries no link".
 *       A real brand page reads "You may get texts with a link to vltr.post to rebook"; the learner then derives
 *       the rule from the evidence (the brand's earlier messages, the WHOIS owner and age).
 *  G76  beginner Headers hide the ARC set (R11 newcomer), so no beginner header spot sits on an ARC-* header.
 *  G77  one record shape per source (R11 tier2): every proxy row carries the client address (clientIp), and every
 *       endpoint timeline says that repeat connections of one process to one address are folded, so a single EDR
 *       connection row against many proxy rows reads as the product's behaviour, not as a gap in the story.
 *  G78  the page source is a tool step (R11 tier1, tier2): in a web case, where a form posts is never handed over on
 *       the first screen. When a form posts to another host than the page's, that host appears nowhere in the
 *       ticket, the arrival line, the tab title or the page text; the learner finds it in View source or the sandbox.
 */
import type { PhishCase } from "../src/lib/phishing/types";

type Report = (code: string, id: string, msg: string) => void;

const DOMAIN = String.raw`(?:[a-z0-9-]+\.)+[a-z]{2,}`;
/** Absolute rule phrasing. Each entry is one shape a playtester used as a one-line decider. */
export const RULE_PHRASES: RegExp[] = [
  /\b(?:will |would |does |do )?never (?:asks?|sends?|texts?|calls?|e-?mails?|requests?|needs?|contains?|carr(?:y|ies)|includes?|uses?|sees?|puts?|shares?)\b/i,
  /\balways (?:sign|log|comes?|uses?|types?|opens?|sends?|goes?|arrives?|starts?|asks?)\b/i,
  /\bonly (?:on|at|from|through|via|after|when|if|by|with) (?!POST\b|GET\b)/i,
  // "<domain> only" as a rule; a sandbox measurement ("Requests after the 302: www.example.com only") is a fact.
  new RegExp(String.raw`(?<!(?:[Rr]equest\w*|contacted|[Hh]osts).{0,40})(?<![\w.-])${DOMAIN}(?:,?\s+(?:and|or)\s+${DOMAIN})*\s+only\b`, "i"),
  /\bthe only (?:charge|way|address|domain|place|link|sender|site|number|page|source|channel|time|reason)\b/i,
  /\b(?:carr(?:y|ies)|contains?|includes?|has|have|holds?) no (?:links?|buttons?|attachments?)\b/i,
];

/** The texts G75 reads, with a readable path for the report. */
export function ruleTexts(c: PhishCase): { where: string; s: string }[] {
  const out: { where: string; s: string }[] = [];
  for (const r of c.tools.businessRecords ?? []) {
    out.push({ where: `Records ${r.spot ?? ""} "${r.title}" title`, s: r.title });
    for (const f of r.fields) out.push({ where: `Records ${r.spot ?? ""} "${r.title}" field "${f.k}"`, s: `${f.k}: ${f.v}` });
  }
  for (const u of c.tools.urls) {
    if (u.screenshotNote) out.push({ where: `URL tool ${u.url} note`, s: u.screenshotNote });
    for (const h of u.httpRequests ?? []) if (h.note) out.push({ where: `URL tool ${u.url} request note`, s: h.note });
  }
  for (const m of c.tools.mailboxSearch?.messages ?? []) out.push({ where: `Mail search message ${m.id}`, s: m.body });
  return out;
}

export function checkRRuleLines(cases: PhishCase[], report: Report): void {
  for (const c of cases) {
    if (c.id === "how-it-works") continue;
    for (const { where, s } of ruleTexts(c)) {
      for (const re of RULE_PHRASES) {
        const m = re.exec(s);
        if (!m) continue;
        const at = Math.max(0, m.index - 50);
        report("G75", c.id, `${where} states a rule ("...${s.slice(at, m.index + m[0].length + 40).replace(/\s+/g, " ")}..."): describe what the sender does, and let the records show it`);
        break;
      }
    }
  }
}

export function checkRArcAtBeginner(cases: PhishCase[], report: Report): void {
  for (const c of cases) {
    if (c.level !== "beginner" || c.artifact.kind !== "email") continue;
    for (const h of c.artifact.headerSpots ?? []) if (/^ARC-/i.test(h.header)) report("G76", c.id, `header spot ${h.spot} sits on ${h.header}, which beginners do not see`);
  }
}

export function checkRRecordShape(cases: PhishCase[], report: Report): void {
  for (const c of cases) {
    if (c.id === "how-it-works") continue;
    const miss = (c.tools.proxyLogs ?? []).filter(r => !r.clientIp);
    if (miss.length) report("G77", c.id, `${miss.length} proxy row(s) without clientIp (${miss.map(r => r.spot ?? r.time).slice(0, 4).join(", ")})`);
    const e = c.tools.endpointEvents;
    if (e?.rows.length && !/\bfold/i.test(e.source)) report("G77", c.id, `the endpoint timeline source does not say that repeat connections are folded ("${e.source.slice(0, 80)}")`);
  }
}

const visible = (c: PhishCase): string => {
  if (c.artifact.kind !== "web") return "";
  const { source: _s, url: _u, ...rest } = c.artifact;
  const strip = (v: unknown): unknown => Array.isArray(v) ? v.map(strip) : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).filter(([k]) => k !== "action").map(([k, x]) => [k, strip(x)])) : v;
  return `${c.title}\n${c.brief}\n${JSON.stringify(strip(rest))}`;
};
export function checkRFormHidden(cases: PhishCase[], report: Report): void {
  for (const c of cases) {
    if (c.artifact.kind !== "web") continue;
    const page = new URL(c.artifact.url).host.toLowerCase();
    const forms: string[] = [];
    const walk = (bs: import("../src/lib/phishing/types").Block[]) => bs.forEach(b => { if (b.t === "form") forms.push(b.action); if (b.t === "popup") walk(b.body); });
    walk(c.artifact.body);
    const text = visible(c).toLowerCase();
    for (const a of forms) {
      let host = ""; try { host = new URL(a, c.artifact.url).host.toLowerCase(); } catch { continue; }
      if (host && host !== page && text.includes(host)) report("G78", c.id, `the form posts to ${host}, and the first screen (ticket, arrival line, title or page text) names it`);
    }
  }
}
