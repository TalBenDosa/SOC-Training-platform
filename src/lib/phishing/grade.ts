/**
 * Grading for a phishing investigation. Pure and isomorphic (the grade API calls it with the
 * server-only key; tests call it directly). The client never holds the key before it submits.
 *
 * Score out of 100. Email cases with an authentication worksheet: verdict 30, indicators 30,
 * worksheet 20, actions 20. Other cases: verdict 35, indicators 45, actions 20.
 *  - Verdict: right disposition. "spam" for a legitimate message (or the reverse) earns a quarter,
 *    a miss on malicious earns 0 (the costly error in a SOC). EVIDENCE RULE (Tal, 2026-12-08):
 *    a right verdict with no cited identifier is a guess and earns half. Cited = at least one
 *    required indicator found with the right label, or the worksheet at least 60% right, or
 *    (a case with nothing to flag and no worksheet) no decoy flagged.
 *  - Worksheet: one share per field (sending IP, envelope domain, From domain, DKIM d=, SPF
 *    authorises the IP, DKIM verifies, SPF aligned, DKIM aligned, DMARC policy, DMARC result).
 *  - Indicators 40: share of required indicators found (a flag on one of its spots; one flag
 *    claims every indicator on that spot). The right type earns the full share, a wrong type half. Bonus indicators add up to +4. Each decoy
 *    flagged costs 3, each other flag on a benign spot costs 1. A case with no required
 *    indicators starts at 40 and only loses for wrong flags.
 *  - Actions 20: share of required actions chosen, minus 5 per wrong action. A case with no
 *    required actions starts at 20.
 */
import { INDICATOR_TYPES, type AuthKey, type IndicatorType, type PhishKey, type ResponseAction, type Verdict } from "./types";

export type AuthAnswer = Partial<Omit<AuthKey, "explain">>;
export const AUTH_FIELDS: { key: keyof Omit<AuthKey, "explain">; label: string; kind: "text" | "bool" | "policy" }[] = [
  { key: "sendingIp", label: "Sending IP (the hop that entered our gateway)", kind: "text" },
  { key: "envelopeDomain", label: "Envelope sender domain (Return-Path)", kind: "text" },
  { key: "fromDomain", label: "Header From domain", kind: "text" },
  { key: "dkimDomain", label: "DKIM signing domain (d=), or none", kind: "text" },
  { key: "spfAuthorizes", label: "SPF of the envelope domain authorises the sending IP", kind: "bool" },
  { key: "dkimValid", label: "DKIM signature verifies (a key is published for s= and d=)", kind: "bool" },
  { key: "spfAligned", label: "Envelope domain aligns with the From domain", kind: "bool" },
  { key: "dkimAligned", label: "DKIM d= aligns with the From domain", kind: "bool" },
  { key: "dmarcPolicy", label: "DMARC policy published for the From domain", kind: "policy" },
  { key: "dmarcPass", label: "DMARC passes", kind: "bool" },
];

export interface PhishSubmission {
  verdict: Verdict;
  flags: { spot: string; type: IndicatorType }[];
  actions: ResponseAction[];
  auth?: AuthAnswer;
}

const normDomain = (v: string) => v.trim().toLowerCase().replace(/^.*@/, "").replace(/^<|>$/g, "").replace(/\.$/, "");
function authFieldOk(field: keyof Omit<AuthKey, "explain">, want: unknown, got: unknown): boolean {
  if (got === undefined || got === null || got === "") return false;
  if (typeof want === "boolean") return got === want;
  if (field === "sendingIp") return String(got).trim() === want;
  if (field === "dmarcPolicy") return String(got) === want;
  return normDomain(String(got)) === normDomain(String(want));
}

export type FlagOutcome = "hit" | "hit_wrong_type" | "bonus" | "decoy" | "benign" | "duplicate";

export interface PhishGradeResult {
  score: number;
  parts: { verdict: number; indicators: number; actions: number; auth?: number };
  max: { verdict: number; indicators: number; actions: number; auth?: number };
  verdictCorrect: boolean;
  /** Right verdict without a cited identifier (graded as a guess). */
  guessed: boolean;
  /** Worksheet, field by field (email cases). */
  auth?: { key: string; label: string; expected: string; given: string; ok: boolean }[];
  authExplain?: string;
  truth: Verdict;
  summary: string;
  reference: string;
  /** Per key indicator: found or missed, with the teaching text. */
  indicators: { type: IndicatorType; weight: "required" | "bonus"; spots: string[]; found: boolean; typeCorrect: boolean; explain: string; proof?: string }[];
  /** Per learner flag: how it was judged. */
  flags: { spot: string; type: IndicatorType; outcome: FlagOutcome; note?: string }[];
  actions: { action: ResponseAction; chosen: boolean; expected: "required" | "wrong" | "neutral" }[];
}

const round = (n: number) => Math.round(n * 10) / 10;

export function gradePhish(key: PhishKey, sub: PhishSubmission): PhishGradeResult {
  const hasAuth = !!key.auth;
  const MAX = hasAuth ? { verdict: 30, indicators: 30, auth: 20, actions: 20 } : { verdict: 35, indicators: 45, actions: 20 };

  // ── Indicators ──
  const spotToInd = new Map<string, number>();
  key.indicators.forEach((ind, i) => ind.spots.forEach(s => { if (!spotToInd.has(s)) spotToInd.set(s, i); }));
  const decoys = new Map((key.decoys ?? []).map(d => [d.spot, d.explain]));

  const found = new Map<number, boolean>(); // index -> typeCorrect
  const flagResults: PhishGradeResult["flags"] = [];
  const seenSpots = new Set<string>();
  let penalty = 0;
  for (const f of sub.flags) {
    if (seenSpots.has(f.spot)) { flagResults.push({ ...f, outcome: "duplicate" }); continue; }
    seenSpots.add(f.spot);
    const idx = spotToInd.get(f.spot);
    if (idx !== undefined) {
      // A spot can carry several indicators (a sender line can be both a look-alike domain and
      // a display-name spoof). One flag claims all of them: a label that matches any of them
      // earns full credit for each, a label that matches none earns half.
      const onSpot = key.indicators.map((k, i) => ({ k, i })).filter(({ k }) => k.spots.includes(f.spot));
      const typeOk = onSpot.some(({ k }) => k.type === f.type);
      for (const { i } of onSpot) if (!found.has(i) || (typeOk && !found.get(i))) found.set(i, typeOk);
      const allBonus = onSpot.every(({ k }) => k.weight === "bonus");
      const better = onSpot.find(({ k }) => k.weight === "required")?.k ?? onSpot[0].k;
      flagResults.push({ ...f, outcome: allBonus ? "bonus" : typeOk ? "hit" : "hit_wrong_type",
        note: typeOk ? undefined : `This spot is right; the better label is "${INDICATOR_TYPES[better.type].label}".` });
    } else if (decoys.has(f.spot)) {
      penalty += 3;
      flagResults.push({ ...f, outcome: "decoy", note: decoys.get(f.spot) });
    } else {
      penalty += 1;
      flagResults.push({ ...f, outcome: "benign" });
    }
  }
  const required = key.indicators.map((k, i) => ({ k, i })).filter(({ k }) => k.weight === "required");
  let indPts: number;
  if (required.length === 0) indPts = MAX.indicators;
  else {
    const share = MAX.indicators / required.length;
    indPts = required.reduce((s, { i }) => s + (found.has(i) ? (found.get(i) ? share : share / 2) : 0), 0);
  }
  const bonusFound = key.indicators.filter((k, i) => k.weight === "bonus" && found.has(i)).length;
  indPts = Math.max(0, Math.min(MAX.indicators, indPts + Math.min(4, bonusFound * 2) - penalty));

  // ── Authentication worksheet ──
  let authRows: PhishGradeResult["auth"];
  let authShare = 0;
  if (key.auth) {
    const k = key.auth;
    authRows = AUTH_FIELDS.map(f => {
      const want = k[f.key];
      const got = sub.auth?.[f.key];
      const ok = authFieldOk(f.key, want, got);
      const show = (v: unknown) => v === undefined || v === "" ? "(blank)" : typeof v === "boolean" ? (v ? "Yes" : "No") : String(v);
      return { key: f.key, label: f.label, expected: show(want), given: show(got), ok };
    });
    authShare = authRows.filter(r => r.ok).length / authRows.length;
  }

  // ── Verdict, with the evidence rule ──
  const verdictCorrect = sub.verdict === key.verdict;
  const citedIndicator = required.some(({ i }) => found.get(i) === true);
  const decoyFlagged = flagResults.some(f => f.outcome === "decoy");
  const cited = citedIndicator || (hasAuth && authShare >= 0.6) || (!hasAuth && required.length === 0 && !decoyFlagged);
  let verdictPts = 0;
  if (verdictCorrect) verdictPts = cited ? MAX.verdict : MAX.verdict / 2;
  else if (key.verdict !== "malicious" && sub.verdict !== "malicious") verdictPts = MAX.verdict / 4;

  // ── Actions ──
  const chosen = new Set(sub.actions);
  const req = key.actions.required, wrong = new Set(key.actions.wrong);
  let actPts = req.length ? (20 * req.filter(a => chosen.has(a)).length) / req.length : 20;
  actPts = Math.max(0, actPts - 5 * sub.actions.filter(a => wrong.has(a)).length);
  const allActs = new Set<ResponseAction>([...req, ...key.actions.wrong, ...sub.actions]);
  const actions = [...allActs].map(a => ({
    action: a, chosen: chosen.has(a),
    expected: (req.includes(a) ? "required" : wrong.has(a) ? "wrong" : "neutral") as "required" | "wrong" | "neutral",
  }));

  const parts = { verdict: round(verdictPts), indicators: round(indPts), actions: round(actPts), ...(hasAuth ? { auth: round(authShare * 20) } : {}) };
  return {
    score: Math.round(parts.verdict + parts.indicators + parts.actions + (parts.auth ?? 0)),
    parts,
    max: MAX,
    verdictCorrect,
    guessed: verdictCorrect && !cited,
    auth: authRows,
    authExplain: key.auth?.explain,
    truth: key.verdict,
    summary: key.summary,
    reference: key.reference,
    indicators: key.indicators.map((k, i) => ({
      type: k.type, weight: k.weight, spots: k.spots, found: found.has(i), typeCorrect: found.get(i) === true, explain: k.explain, proof: k.proof,
    })),
    flags: flagResults,
    actions,
  };
}
