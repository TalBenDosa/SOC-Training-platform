/**
 * Grading for a phishing investigation. Pure and isomorphic (the grade API calls it with the
 * server-only key; tests call it directly). The client never holds the key before it submits.
 *
 * Score out of 100:
 *  - Verdict 40: right disposition. "spam" for a legitimate message (or the reverse) earns 10,
 *    a miss on malicious earns 0 (the costly error in a SOC).
 *  - Indicators 40: share of required indicators found (a flag on one of its spots; one flag
 *    claims every indicator on that spot). The right type earns the full share, a wrong type half. Bonus indicators add up to +4. Each decoy
 *    flagged costs 3, each other flag on a benign spot costs 1. A case with no required
 *    indicators starts at 40 and only loses for wrong flags.
 *  - Actions 20: share of required actions chosen, minus 5 per wrong action. A case with no
 *    required actions starts at 20.
 */
import { INDICATOR_TYPES, type IndicatorType, type PhishKey, type ResponseAction, type Verdict } from "./types";

export interface PhishSubmission {
  verdict: Verdict;
  flags: { spot: string; type: IndicatorType }[];
  actions: ResponseAction[];
}

export type FlagOutcome = "hit" | "hit_wrong_type" | "bonus" | "decoy" | "benign" | "duplicate";

export interface PhishGradeResult {
  score: number;
  parts: { verdict: number; indicators: number; actions: number };
  verdictCorrect: boolean;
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
  // ── Verdict ──
  let verdictPts = 0;
  if (sub.verdict === key.verdict) verdictPts = 40;
  else if (key.verdict !== "malicious" && sub.verdict !== "malicious") verdictPts = 10;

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
  if (required.length === 0) indPts = 40;
  else {
    const share = 40 / required.length;
    indPts = required.reduce((s, { i }) => s + (found.has(i) ? (found.get(i) ? share : share / 2) : 0), 0);
  }
  const bonusFound = key.indicators.filter((k, i) => k.weight === "bonus" && found.has(i)).length;
  indPts = Math.max(0, Math.min(40, indPts + Math.min(4, bonusFound * 2) - penalty));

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

  const parts = { verdict: verdictPts, indicators: round(indPts), actions: round(actPts) };
  return {
    score: Math.round(parts.verdict + parts.indicators + parts.actions),
    parts,
    verdictCorrect: sub.verdict === key.verdict,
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
