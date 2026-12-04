/**
 * POST /api/dashboard/incident-report
 *
 * Grades a student's free-text incident report against WHAT ACTUALLY HAPPENED.
 * Stage B2: every report names only its training (a recorded shift id, or "guest" with the
 * guest token) and the browser's elapsed time. The server finds the incident on screen in
 * its own timeline, grades against that story's answer and the rows the learner could see,
 * and never reads an answer from the request (the browser no longer has one). A guest's
 * report is graded the same way and never recorded. The grader:
 *   - rewards citing genuine evidence of THIS attack, and takes points for values
 *     that are not part of it (precision, GRADE-010),
 *   - catches FABRICATED data (values the student invented that appear nowhere in
 *     the feed, e.g. "host:koko") and calls it out,
 *   - reads the attack the report names as a team lead would (reportIdentification.ts):
 *     the wrong attack, a list of attacks or the alert text pasted back never pass.
 *
 * Scoring rubric (0-100):
 *   Attack Identification  (0-40): the attack named, in the analyst's own words
 *   Evidence               (0-30): specific, REAL indicators of this attack
 *   Action & Impact        (0-30): recommended response + business impact stated
 *
 * Pass threshold: score >= 60, the attack identified, at least one real indicator, nothing invented.
 */

import { NextResponse } from "next/server";
import { asObject } from "@/lib/http/body";
import { getAuthedUser } from "@/lib/auth/apiGuard";
import { checkAiBudget, recordAiUsage } from "@/lib/ai/usage";
import { analyseIndicators } from "@/lib/dashboard/indicatorAnalysis";
import { getSupabaseAdminClient } from "@/lib/supabase/admin";
import { recordIncident } from "@/lib/progress/record";
import { ENGLISH_ONLY_MESSAGE, isEnglishOnly } from "@/lib/dashboard/reportLanguage";
import { identifyAttack } from "@/lib/dashboard/reportIdentification";
import {
  PASTE_SHARE, blamedDecoys, claimedValues, descriptionsOf, isCommonValue, scoringIndicators, verbatimShare, withPathSegments,
} from "@/lib/dashboard/reportEvidence";
import { buildSystemPrompt, buildUserPrompt, filterModelProse } from "@/lib/dashboard/reportFeedback";
import { MAX_REPORT_ATTEMPTS } from "@/lib/dashboard/reportRules";
import { loadShift, saveStories, saveStoriesIfUnset, type ShiftRow } from "@/lib/dashboard/shiftStore";
import { ADVANCE_CATCHES, storyHasOpened, type ShiftStory, type StoryTruth } from "@/lib/dashboard/soloShift";
import { edrReviewOf, type EdrReviewItem } from "@/lib/dashboard/edrDecisions";
import { GUEST_ENDED, guestTokenOf, injectedWallAt, openShift, type ShiftHandle } from "@/lib/dashboard/shiftAccess";
import { chainRowsOf, decoysSeenOf, openStoryIndex, truthOf } from "@/lib/dashboard/shiftRuntime";
import type { TimelineRow } from "@/lib/dashboard/shiftTimeline";
import { toWire } from "@/lib/dashboard/feedWire";
import { describeEvent } from "@/lib/sim/describeEvent";
import type { TelemetryEvent } from "@/lib/sim/types";
import { storyThemes } from "@/lib/team/storyCategory";
import type { SupabaseClient } from "@supabase/supabase-js";
import type { AuthedUser } from "@/lib/auth/apiGuard";

export const runtime = "nodejs";
export const maxDuration = 60;

export interface IncidentReportRequest {
  company: string;
  summary: string;
  /** The training: a recorded shift's id, or "guest" (the token then rides in `token` or the x-shift-token header). */
  shiftId?: string;
  token?: string;
  /** The browser's streamed elapsed time (bounded by the server). */
  elapsed?: number;
  /** PRO-021: the offsets the rows reached the browser with (shiftClock.ts), so the chain shows the feed's times. */
  clock?: string;
  /** Rows the learner opened: opaque row id -> wall ms first opened (the time-to-detect metric). */
  opened?: Record<string, number>;
  /** When the report form opened (wall ms), for the learner's Progress page. */
  reportOpenedAt?: number;
  /**
   * B1 compatibility only (a shift dealt before the server ran the feed): the story the report is about and
   * the serialized feed, used only to tell a quoted value from an invented one. Ignored for a B2 training,
   * whose "seen" text is the rows the server released.
   */
  storyId?: string;
  evidenceText?: string;
  /** Never trusted (the truth is the server's alone); kept so an old client's request still parses. */
  attackTitle?: string;
  attackMitreTechniques?: string[];
  realIndicators?: string[];
  incident?: Record<string, unknown>;
}

/** The grader's input: the request, plus what only the server knows. */
interface GradeInput extends IncidentReportRequest {
  themes?: string[];
  /** Values of the approved look-alike activity (never evidence; blaming one costs points). */
  decoys?: string[];
  /** The attack rows' alert text kept by the server (paste detection that does not rely on the browser). */
  texts?: string[];
  /** The last report this incident accepts: only now does a wrong attack get named as wrong. */
  finalAttempt?: boolean;
}

export interface IncidentReportResponse {
  score: number;
  passed: boolean;
  feedback: string;
  strengths: string[];
  gaps: string[];
  /** How the score was produced. "ai" = the model wrote the prose; "deterministic" =
   *  the rubric's own prose. The score is always the rubric's. */
  graded_by: "ai" | "deterministic";
  /** The three rubric components behind `score`: identification /40, evidence /30, action and impact /30. */
  subScores?: { attack: number; ioc: number; action: number };
  /** True when a PASSING report was graded against the server's answer and credited (Stage B1).
   *  A failed report always reads false, so the field says nothing about whether an attack is on screen. */
  recorded?: boolean;
  /** Stage B2: a passing report that credited its incident (signed-in: recorded; guest: kept in its token). */
  credited?: boolean;
  /** A passing report on an incident an earlier report already credited (CODE-003: the only case the form says so). */
  alreadyCredited?: boolean;
  /** A guest's training after this report (its credit lives in the token). */
  token?: string;
  /** CODE-301: the review of the EDR calls made so far, with a credited report only. */
  edrReview?: EdrReviewItem[];
  /** This catch secured the company (the training's second credited catch; written by the server, GRADE-015). */
  secured?: boolean;
  /** Coaching: streamed time from the attack's first row to this report (ms). Passing reports only. */
  responseMs?: number | null;
  /** When the incident's attack reached the feed, and when the learner first opened one of its rows (wall ms). Passing reports only. */
  injectedAt?: number | null;
  firstOpenedAt?: number | null;
  /** After a pass: the approved look-alikes seen this shift and why they were benign. */
  decoys?: { label: string; source: string; fp_explanation: string }[];
  /** After a credited pass: the incident's attack rows in the feed (opaque ids) with their techniques, for the chain board. */
  chain?: unknown[];
}

// ── Heuristic grade ───────────────────────────────────────────────────────────

const ACTION = /isolat|block|reset|revok|escalat|notif|contain|suspend|disabl|investigat|remediat|patch|quarantin|rotat|recall|purge|kill|terminat|delet|remov|rate.?limit|monitor|hunt|collect|lock|deactivat|freez|revers|re-?image|rebuild|sinkhole|take down|takedown/i;
const IMPACT = /data|breach|operat|customer|patient|financ|revenue|service|regulat|legal|reputation|risk|impact|compromise|stolen|loss|disrupt|exposure|fraud|privacy|outage/i;
const GENERIC = /\b(incident|attack|threat|breach|suspicious|intrusion|compromise[ds]?|unauthori[sz]ed|anomal(y|ous))\b/i;

function heuristicGrade(req: GradeInput): IncidentReportResponse & { _cited: string[]; _fabricated: string[] } {
  const { summary: rawSummary, realIndicators = [], evidenceText = "", attackMitreTechniques = [], themes = [], decoys = [] } = req;
  // QA-DASH-1: the guided form joins its field LABELS into the text ("Business
  // impact:", "Recommended action:" ...). Score the student's own words only.
  const summary = rawSummary.replace(/^\s*(what happened|evidence \(iocs\)|recommended action|business impact)\s*:\s*/gim, "");
  // No answer at all (nothing of an attack is on screen, or the report is about no incident of this
  // training): graded the same way, against nothing, so it can never pass (GRADE-012, CASE-001).
  const hasTruth = realIndicators.length > 0 || attackMitreTechniques.length > 0 || themes.length > 0;

  // ── Component 1: Attack Identification (0-40) ───────────────────────────
  const id = identifyAttack(summary, { mitre: attackMitreTechniques, themes, known: [...realIndicators, ...decoys] });
  // GRADE-004: ATT&CK credit only for a short, mostly right mapping, never for a spray of IDs.
  const realTech = attackMitreTechniques.map(x => x.toUpperCase());
  const citedTech = [...new Set([...summary.toUpperCase().matchAll(/\bT1\d{3}(?:\.\d{3})?\b/g)].map(m => m[0]))];
  const techHits = citedTech.filter(c => realTech.some(r => r === c || r.split(".")[0] === c.split(".")[0]));
  const hasMitre = citedTech.length > 0 && citedTech.length <= 8 && techHits.length * 2 >= citedTech.length;
  // GRADE-003: the alert text pasted back is not a finding.
  const pasted = verbatimShare(summary, [...(req.texts ?? []), ...descriptionsOf(evidenceText)]) > PASTE_SHARE;

  let attackScore: number;
  if (id.multiFamily || pasted || (hasTruth && id.wrongType)) attackScore = Math.min(10, GENERIC.test(summary) || id.foreignNames.length ? 10 : 0);
  else if (hasTruth && id.strong) attackScore = 30 + (id.ownNames.length >= 2 ? 5 : 0) + (hasMitre ? 5 : 0);
  else if (hasTruth && id.weak) attackScore = 20 + (hasMitre ? 5 : 0);
  else attackScore = (GENERIC.test(summary) || id.foreignNames.length ? 10 : 0) + (hasMitre ? 5 : 0);
  attackScore = Math.min(40, attackScore);
  const identified = hasTruth && id.identified && !pasted;

  // ── Component 2: Evidence (0-30), against the answer, with precision ──────
  const text = withPathSegments(summary);
  // GRADE-005: everyday binaries and service domains are not this incident's indicators; PRO-002: nor decoy values.
  const real = scoringIndicators(realIndicators, decoys);
  // The browser's feed only decides "invented or not"; it never makes a value evidence (GRADE-009).
  const { cited, fabricated } = analyseIndicators(text, real, [evidenceText, ...realIndicators, ...decoys].join(" "));
  const realLower = new Set(realIndicators.map(r => r.toLowerCase()));
  const decoyLower = new Set(decoys.map(r => r.toLowerCase()));
  const fabricatedLower = new Set(fabricated.map(f => f.toLowerCase()));
  // GRADE-010: values that are in the feed but not part of this attack.
  const unrelated = claimedValues(text).filter(v => {
    const lv = v.toLowerCase();
    return !realLower.has(lv) && !decoyLower.has(lv) && !fabricatedLower.has(lv) && !isCommonValue(v)
      && ![...realLower].some(r => r.includes("@") && r.split("@")[0] === lv);
  });
  const blamed = blamedDecoys(summary, decoys);
  const hasFabrication = fabricated.length > 0;
  let iocScore: number;
  if (hasFabrication) iocScore = Math.min(5, cited.length > 0 ? 5 : 0);
  else iocScore = Math.max(0, Math.min(30, cited.length * 12 - unrelated.length * 4 - blamed.length * 6));
  const dumping = unrelated.length > Math.max(3, cited.length * 2);
  const evidenced = cited.length > 0 && !dumping;

  // ── Component 3: Action & Impact (0-30) ─────────────────────────────────
  const hasAction = ACTION.test(summary);
  const hasImpact = IMPACT.test(summary);
  const actionScore = (hasAction ? 15 : 0) + (hasImpact ? 15 : 0);

  const score = Math.min(100, attackScore + iocScore + actionScore);
  const passed = hasTruth && score >= 60 && evidenced && !hasFabrication && identified;

  // ── Feedback (GRADE-018): what was right, what is missing, where to look. Never the answer. ──
  // PRO-026 / GRADE-010 / SEC-007: a failed report names only KINDS of gaps (identification, evidence not tied to
  // the attack, action, impact), never how many or which of the quoted values belong to the attack: a count told
  // a trainee which of their values was a decoy, and a replayed report could read it value by value.
  const strengths: string[] = [];
  const gaps: string[] = [];
  if (passed && cited.length > 0) {
    strengths.push(`Cited ${cited.length} value${cited.length > 1 ? "s" : ""} of the attack itself (${cited.slice(0, 3).join(", ")}).`);
  }
  if (passed && id.strong) strengths.push("Named the attack precisely, in your own words.");
  // A response verb either appears or it does not; impact words are not read for sense, so not praised.
  if (hasAction) strengths.push("Included a response action.");

  if (hasFabrication) {
    // QA-DASH-2: never name the real values here.
    gaps.push(`Couldn't verify: "${fabricated.slice(0, 3).join('", "')}" ${fabricated.length > 1 ? "do" : "does"} not appear anywhere in the logs. Re-check the value against the raw record and quote what you can actually see, character for character.`);
  }
  if (pasted) {
    gaps.push("Your report repeats the alert text. Write what you found in your own words: what the attacker did, across which hosts and accounts, and what is at risk.");
  } else if (id.multiFamily) {
    gaps.push("Name the one attack you found and say why. A list of possible attacks is not a verdict.");
  } else if (!identified) {
    // CASE-006: which attack it was not is said only when the incident takes no more reports.
    gaps.push(id.wrongType && req.finalAttempt && hasTruth
      ? "The attack you named does not match what the logs show. Read the rows again in order: what did the attacker do first, and what did it lead to?"
      : "Identification: the report does not yet name the attack the logs show. Say what the attacker did, as one attack, and which rows show it.");
  } else if (passed && !id.strong) {
    gaps.push("You named the kind of attack. Name the technique itself (what exactly the attacker did) for full identification points.");
  }
  if (!passed) {
    // One kind-level line, the same whether no value or too many values fail to tie to the attack.
    if (!hasFabrication && !evidenced) {
      gaps.push("Evidence: tie your evidence to the attack. Quote the values from the attack's own rows (a host, account, address, file, hash or cloud resource you can see) and leave out values from routine activity. A report needs evidence to pass; \"a suspicious IP\" does not count.");
    }
  } else {
    // GRADE-018: on a pass, every lost point is explained (the attack is caught, so its evidence may be discussed).
    if (attackScore < 40 && id.strong) {
      const miss: string[] = [];
      if (id.ownNames.length < 2) miss.push("describe the attack in a second way too (what the attacker did and what it achieved)");
      if (!hasMitre) miss.push("map it to its MITRE ATT&CK technique ID (a T-number)");
      if (miss.length) gaps.push(`Identification ${attackScore}/40: for the full 40, ${miss.join(" and ")}.`);
    } else if (attackScore < 40 && !hasMitre) {
      gaps.push(`Identification ${attackScore}/40: also map the attack to its MITRE ATT&CK technique ID (a T-number).`);
    }
    // PRO-107: every kind of evidence point lost is named, and only a deduction that cost points is mentioned
    // (a full 30/30 never says "each one costs points"). On a pass the off-attack values may be named.
    const earned = Math.min(30, cited.length * 12);
    const deducted = earned - iocScore;
    const why: string[] = [];
    if (earned < 30) {
      why.push(real.length > cited.length
        ? `each value of the attack you quote adds 12 points and your report names ${cited.length}; the attack touched more hosts, accounts or addresses, so follow the rows that share the user, host or address`
        : "each value of the attack you quote adds 12 points; quote three or more of its own values for the full 30");
    }
    if (deducted > 0 && unrelated.length > 0) {
      why.push(`values that are not part of this attack cost points (${unrelated.slice(0, 3).join(", ")}${unrelated.length > 3 ? ", ..." : ""}); quote only what ties to it`);
    }
    if (deducted > 0 && blamed.length > 0) {
      why.push("a value you treat as part of the attack belongs to routine, approved activity, and that cost points");
    }
    if (why.length) gaps.push(`Evidence ${iocScore}/30: ${why.join("; ")}.`);
  }
  // PRO-002 on a pass only: on a failed report it would mark one of the quoted values as a decoy (PRO-026).
  if (passed && blamed.length > 0) {
    gaps.push("A value you treat as part of the attack belongs to routine, approved activity in the logs. Separate the approved actions from the malicious ones.");
  }
  if (!hasAction) gaps.push("Missing: state what to do (isolate the host, block the address, reset or revoke credentials, escalate).");
  if (!hasImpact) gaps.push("Missing: explain the business risk or potential impact.");

  const parts = `Identification ${attackScore}/40, evidence ${iocScore}/30, action and impact ${actionScore}/30.`;
  const feedback = passed
    ? `Report passed: ${score}/100. ${parts}`
    : score >= 60
      ? `Report scored ${score}/100 but does not pass. ${gaps[0] ?? ""}`.trim()
      : `Report scored ${score}/100, below the 60-point pass mark. ${gaps[0] ?? "Name the attack, quote real values from its rows and state a response."}`;

  return { score, passed, feedback, strengths, gaps, graded_by: "deterministic", subScores: { attack: attackScore, ioc: iocScore, action: actionScore }, _cited: cited, _fabricated: fabricated };
}

/** The public grade (the internals stripped). */
function publicGrade(g: ReturnType<typeof heuristicGrade>): IncidentReportResponse {
  const { _cited, _fabricated, ...out } = g;
  void _cited; void _fabricated;
  return out;
}

// ── Handler ───────────────────────────────────────────────────────────────────

/** A report graded against the server's own answer: the training and the story it is about. */
interface Verified {
  storyId: string;
  /** A recorded training (B1 or B2). */
  db?: { admin: SupabaseClient; user: AuthedUser; shift: ShiftRow };
  /** B2: the training's handle, the index of the incident on screen and the bounded elapsed time. */
  b2?: { h: ShiftHandle; k: number; elapsed: number };
}

/**
 * Grades, then keeps what the server's answer allows: the story's attempts, best passed score and catch (in
 * dashboard_shifts, or in a guest's token), the graded report in the learner's history (dashboard_incidents,
 * 0101) under the server's title and techniques, and, on the training's second catch, the company secured
 * (user_progress.cleared_companies, GRADE-015). A report the server could not verify is graded, never kept.
 */
export async function POST(req: Request) {
  const captured: { body?: GradeInput; verified?: Verified } = {};
  const res = await grade(req, captured);
  const body = captured.body;
  if (!res.ok || !body?.summary?.trim()) return res;
  let data: IncidentReportResponse;
  try { data = await res.clone().json() as IncidentReportResponse; } catch { return res; }
  const v = captured.verified;
  if (!v || typeof data.score !== "number") return NextResponse.json({ ...data, recorded: false, credited: false });
  const extra: Partial<IncidentReportResponse> = {};
  let recorded = false;
  let credited = false;
  let alreadyCredited = false;
  try {
    const now = new Date().toISOString();
    const b2 = v.b2;
    const tl = b2?.h.timeline();
    // The incident's timing, from the server's timeline (B2).
    if (b2 && tl) {
      const openAt = tl.marks[b2.k]?.openAt ?? null;
      // CODE-005: the wall time its first attack row reached the feed (never streamed time taken from wall time).
      extra.injectedAt = injectedWallAt(b2.h, tl, b2.k, body.clock, b2.elapsed);
      const ids = new Set(tl.rows.filter(r => r.story === b2.k && r.attack && r.releaseAt <= b2.elapsed).map(r => r.key));
      const opened = Object.entries(body.opened ?? {}).filter(([id, at]) => ids.has(id) && typeof at === "number").map(([, at]) => at);
      extra.firstOpenedAt = opened.length ? Math.min(...opened) : null;
      extra.responseMs = openAt != null ? Math.max(0, b2.elapsed - openAt) : null;
    }
    if (v.db) {
      const { admin, user, shift } = v.db;
      const target = (s: ShiftStory, i: number) => (b2 ? i === b2.k : s.storyId === v.storyId);
      let firstCatch = data.passed && !shift.stories.find(target)?.caughtAt;
      alreadyCredited = data.passed && !firstCatch;
      const stories = shift.stories.map((s, i) => !target(s, i) ? s : {
        ...s,
        attempts: (s.attempts ?? 0) + 1,
        // GRADE-011: a failed report never raises the best score (and so never the XP).
        bestScore: data.passed ? Math.max(s.bestScore ?? 0, data.score) : s.bestScore,
        caughtAt: s.caughtAt ?? (data.passed ? now : null),
        ...(data.passed && s.caughtElapsed == null && b2 ? { caughtElapsed: b2.elapsed } : {}),
      });
      // CODE-007 (open, needs a migration): the whole array read at request start is written back, so a
      // concurrent /next or debrief write can be lost. Fix: a per-story jsonb_set RPC.
      // CODE-109: a first catch is written only while the story is still uncaught in the stored row, so of two
      // passing reports racing on one incident exactly one credits it.
      const ki = shift.stories.findIndex(target);
      let saved: boolean;
      try { saved = firstCatch && ki >= 0 ? await saveStoriesIfUnset(admin, shift.id, stories, ki, "caughtAt") : await saveStories(admin, shift.id, stories); }
      catch (e) {
        // CODE-003: the report could not be kept. Never answer "passed, not credited" (the form would say the
        // incident was already credited and the attack would later be debriefed as missed): the attempt was not
        // counted, so the learner submits again.
        console.error("[incident-report] save failed:", e instanceof Error ? e.message : e);
        return NextResponse.json({ error: data.passed ? REPORT_NOT_SAVED_PASSED : REPORT_NOT_SAVED }, { status: 503 });
      }
      if (!saved && firstCatch) {
        // Lost the race to another passing report, or the training ended meanwhile: the stored row tells which.
        let cur: ShiftRow | null = null;
        try { cur = await loadShift(admin, shift.id, user.id); } catch { cur = null; }
        if (cur && !cur.ended_at && cur.stories[ki]?.caughtAt) { firstCatch = false; alreadyCredited = true; saved = true; }
      }
      if (!saved) {
        return NextResponse.json({ error: "This training has ended." }, { status: 410 });
      }
      const ctx = {
        shiftKey: shift.id, incidentKey: `${shift.id}:${b2 ? b2.k : v.storyId}`, storyId: v.storyId,
        injectedAt: extra.injectedAt ?? null, firstOpenedAt: extra.firstOpenedAt ?? null,
        reportOpenedAt: typeof body.reportOpenedAt === "number" ? body.reportOpenedAt : null,
      };
      let kept = false;
      try {
        kept = await recordIncident(admin, {
          // SEC-011: the incident belongs to the organisation the training ran in, not the one active now.
          userId: user.id, orgId: shift.org_id ?? user.orgId, outcome: data.passed ? "passed" : "failed",
          incident: ctx, company: body.company, title: body.attackTitle, mitre: body.attackMitreTechniques,
          summary: body.summary, score: data.score, subScores: data.subScores ?? null, gradedBy: data.graded_by,
          feedback: data.feedback, strengths: data.strengths, gaps: data.gaps,
        });
      } catch (e) { console.error("[incident-report] history record failed:", e instanceof Error ? e.message : e); }
      recorded = kept && data.passed;
      // B2: the catch is the shift row just saved; the history row above is the learner's Progress copy.
      credited = firstCatch && (b2 ? true : recorded);
      // GRADE-015: the company is secured by the server, on the training's second credited catch. CODE-012:
      // `secured` is said only once the write succeeded (CODE-008: under the training's organisation).
      if (b2 && credited && stories.filter(s => s.caughtAt).length >= ADVANCE_CATCHES) {
        try {
          await secureCompany(admin, user, shift.company_id, shift.org_id ?? user.orgId);
          extra.secured = true;
        } catch (e) { console.error("[incident-report] secure company failed:", e instanceof Error ? e.message : e); }
      }
    } else if (b2 && b2.h.ref.kind === "guest") {
      const g = b2.h.ref.guest;
      const firstCatch = data.passed && g.deals[b2.k]?.ce == null;
      alreadyCredited = data.passed && !firstCatch;
      const deals = g.deals.map((x, i) => i !== b2.k ? x : {
        ...x, n: (x.n ?? 0) + 1,
        ...(data.passed ? { b: Math.max(x.b ?? 0, data.score) } : {}),
        ...(data.passed && x.ce == null ? { ce: b2.elapsed } : {}),
      });
      extra.token = guestTokenOf({ ...g, deals });
      credited = firstCatch;
      if (credited && deals.filter(x => x.ce != null).length >= ADVANCE_CATCHES) extra.secured = true;
    }
    if (data.passed && b2 && tl) {
      extra.decoys = decoyDebrief(decoysSeenOf(tl, b2.elapsed));
      // CODE-301: the EDR calls made so far are reviewed with a credited report (never before one).
      if (credited) extra.edrReview = edrReviewOf(b2.h, body.clock);
      if (credited) {
        // PRO-021: each row at the time the feed showed it, however long the feed was paused since.
        const deltaOf = b2.h.rowDelta(body.clock, b2.elapsed);
        extra.chain = chainRowsOf(tl, b2.k, b2.elapsed).map(r => chainRow(r, b2.h.plan.company, deltaOf(r)));
      }
    }
  } catch (e) {
    console.error("[incident-report] record failed:", e instanceof Error ? e.message : e);
  }
  // A failed report carries none of the timing or after-the-fact material (it would say an attack is on screen).
  const after: Partial<IncidentReportResponse> = data.passed ? { ...extra, alreadyCredited } : (extra.token ? { token: extra.token } : {});
  return NextResponse.json({ ...data, ...after, recorded, credited });
}

/** CODE-003: the shift write failed; the report was graded but not kept, and the learner submits again. */
const REPORT_NOT_SAVED_PASSED = "Your report passed but could not be saved. Submit it again (your report is kept below).";
const REPORT_NOT_SAVED = "Your report could not be saved. Submit it again (your report is kept below).";

/** The approved look-alikes the learner saw, once each, and why they were benign (after a pass only). */
function decoyDebrief(events: TelemetryEvent[]) {
  const seen = new Set<string>();
  const out: { label: string; source: string; fp_explanation: string }[] = [];
  for (const e of events) {
    if (!e.fp_explanation || seen.has(e.fp_explanation)) continue;
    seen.add(e.fp_explanation);
    const line = describeEvent(e, { fieldsOnly: true, preferFields: true });
    out.push({ label: (line.length > 90 ? `${line.slice(0, 87)}...` : line) || e.event_type || e.source, source: e.source, fp_explanation: e.fp_explanation });
  }
  return out.slice(0, 6);
}

/** A chain-board row: the wire row plus its technique (the attack is caught, so it may be named). */
function chainRow(r: TimelineRow, company: string, delta: number) {
  return { ...toWire(r, company, delta), mitre_technique: r.event.mitre_technique ?? null, mitre_tactic: r.event.mitre_tactic ?? null };
}

/**
 * Add the company to the learner's secured companies (service role; from 0136 the browser cannot write it).
 * Throws when it could not be written (CODE-012), so the caller never says "secured" for a company it did not
 * record. A new row is created under the training's organisation (CODE-008).
 */
async function secureCompany(admin: SupabaseClient, user: AuthedUser, companyId: string, orgId: string | null) {
  const { data, error } = await admin.from("user_progress").select("cleared_companies").eq("user_id", user.id).maybeSingle();
  if (error) throw new Error(error.message);
  const cur = (data as { cleared_companies?: unknown } | null)?.cleared_companies;
  const list = Array.isArray(cur) ? cur.filter((x): x is string => typeof x === "string") : [];
  if (list.includes(companyId)) return;
  const next = [...list, companyId];
  if (data) {
    const { error: upErr } = await admin.from("user_progress").update({ cleared_companies: next }).eq("user_id", user.id);
    if (upErr) throw new Error(upErr.message);
  } else if (orgId) {
    const { error: insErr } = await admin.from("user_progress").insert({ user_id: user.id, org_id: orgId, cleared_companies: next });
    if (insErr) throw new Error(insErr.message);
  } else {
    throw new Error("no organization to record the secured company under");
  }
}

/** The incident has had all the reports it accepts: nothing is graded or kept. */
const ATTEMPTS_USED: IncidentReportResponse = {
  score: 0,
  passed: false,
  feedback: `This incident has had its ${MAX_REPORT_ATTEMPTS} reports, so this one is not graded. Close the report and keep monitoring the feed.`,
  strengths: [],
  gaps: [],
  graded_by: "deterministic",
};

/**
 * "signin": the learner's session lapsed; "unavailable": the training could not be read (a database or setup
 * error). Both are answered with an error and never graded against nothing (CODE-002: that grading told the
 * learner the values they copied from the logs "do not appear anywhere in the logs").
 */
type Truth = { verified: Verified; body: GradeInput } | { neutral: GradeInput } | "attempts-used" | "ended" | "signin" | "unavailable" | null;

/**
 * The answer a report is graded against. B2: the training's incident on screen in the server's own timeline
 * (the newest story, once its first attack row reached the feed by the bounded elapsed time), and as "seen"
 * text the rows the learner could see. B1 (a shift dealt before B2): the story the request names, once its
 * wall-clock opensAt passed. A report about no attack (none on screen, no training) is graded against
 * nothing: a normal, neutral fail, never "there is no attack yet" (GRADE-012, CASE-001).
 */
async function serverTruth(req: Request, body: GradeInput): Promise<Truth> {
  if (!body.shiftId) return null;
  const neutral: GradeInput = { ...body, attackTitle: undefined, attackMitreTechniques: [], realIndicators: [], themes: [], decoys: [], texts: [] };
  const h = await openShift(req, body.shiftId, body.token);
  if (h instanceof NextResponse) {
    if (h.status === 409) return legacyTruth(body, neutral);
    // PRO-022: an ended training grades nothing more. A training that no longer opens (unknown, another
    // learner's, or past SHIFT_MAX_AGE_MS) is refused the same way, and so is one that cannot be read right now
    // (CODE-002: a lapsed session, a database error): never graded against nothing, which told the learner
    // their real values "do not appear anywhere in the logs".
    if (h.status === 401) return "signin";
    if (h.status >= 500) return "unavailable";
    return "ended";
  }
  if (h.ended) return "ended";
  const elapsed = h.bound(body.elapsed);
  const tl = h.timeline();
  const k = openStoryIndex(tl, elapsed);
  // What the learner could see: the rows released so far, as the browser received them (native records included).
  const deltaOf = h.rowDelta(body.clock, elapsed);
  const seen = JSON.stringify(tl.rows.filter(r => r.releaseAt <= elapsed).map(r => toWire(r, h.plan.company, deltaOf(r))));
  if (k < 0) return { neutral: { ...neutral, evidenceText: seen } };
  const attempts = h.ref.kind === "db" ? h.ref.row.stories[k]?.attempts ?? 0 : h.ref.guest.deals[k]?.n ?? 0;
  if (attempts >= MAX_REPORT_ATTEMPTS) return "attempts-used";
  const t: StoryTruth = h.ref.kind === "db" && h.ref.row.stories[k] ? h.ref.row.stories[k] : truthOf(tl, k);
  return {
    verified: {
      storyId: t.storyId,
      ...(h.ref.kind === "db" ? { db: { admin: h.ref.admin, user: h.ref.user, shift: h.ref.row } } : {}),
      b2: { h, k, elapsed },
    },
    body: {
      ...body, attackTitle: t.title, attackMitreTechniques: t.mitre, realIndicators: t.indicators,
      themes: storyThemes(t.storyId), decoys: t.decoys ?? [], texts: t.texts ?? [], evidenceText: seen,
      finalAttempt: attempts + 1 >= MAX_REPORT_ATTEMPTS,
    },
  };
}

/** B1: a shift dealt before the server ran the feed, graded as B1 did against the story the request names. */
async function legacyTruth(body: GradeInput, neutral: GradeInput): Promise<Truth> {
  // CODE-002: a training the server cannot read is refused, never graded against nothing.
  const user = await getAuthedUser();
  if (!user) return "signin";
  const admin = getSupabaseAdminClient();
  if (!admin) return "unavailable";
  let shift: ShiftRow | null;
  try { shift = await loadShift(admin, body.shiftId, user.id); } catch { return "unavailable"; }
  if (!shift || shift.ended_at) return "ended";
  const st = body.storyId ? shift.stories.find(s => s.storyId === body.storyId) : undefined;
  if (!st || !storyHasOpened(st, Date.now())) return { neutral };
  const attempts = st.attempts ?? 0;
  if (attempts >= MAX_REPORT_ATTEMPTS) return "attempts-used";
  return {
    verified: { storyId: st.storyId, db: { admin, user, shift } },
    body: {
      ...body, attackTitle: st.title, attackMitreTechniques: st.mitre, realIndicators: st.indicators,
      themes: storyThemes(st.storyId), decoys: st.decoys ?? [], texts: st.texts ?? [],
      finalAttempt: attempts + 1 >= MAX_REPORT_ATTEMPTS,
    },
  };
}

async function grade(req: Request, captured: { body?: GradeInput; verified?: Verified }): Promise<NextResponse> {
  let body: GradeInput;
  try {
    body = asObject(await req.json());
  } catch {
    // Malformed body: clean 400 JSON, not an unhandled 500. The client treats
    // any non-ok response as a failure and re-prompts; it never fail-opens.
    return NextResponse.json({ error: "Invalid request body." }, { status: 400 });
  }

  // Bound every client field (the summary goes into a PAID model prompt; wrong types must not throw).
  // Stage B2: the answer never comes from the request, whatever it carries.
  const rawOpened = body?.opened && typeof body.opened === "object" && !Array.isArray(body.opened) ? body.opened as Record<string, unknown> : null;
  body = {
    company: String(body?.company ?? "").slice(0, 120),
    summary: String(body?.summary ?? "").slice(0, 8000),
    attackTitle: undefined, attackMitreTechniques: [], realIndicators: [],
    // B1 compatibility only: the feed the browser saw, to tell a quoted value from an invented one.
    evidenceText: String(body?.evidenceText ?? "").slice(0, 500_000),
    shiftId: typeof body?.shiftId === "string" ? body.shiftId.slice(0, 64) : undefined,
    token: typeof body?.token === "string" ? body.token.slice(0, 4000) : undefined,
    storyId: typeof body?.storyId === "string" ? body.storyId.slice(0, 120) : undefined,
    elapsed: typeof body?.elapsed === "number" && Number.isFinite(body.elapsed) ? body.elapsed : undefined,
    clock: typeof body?.clock === "string" ? body.clock.slice(0, 8_000) : undefined,
    opened: rawOpened ? Object.fromEntries(Object.entries(rawOpened).slice(0, 2000).filter(([k, v]) => typeof v === "number" && k.length <= 64)) as Record<string, number> : undefined,
    reportOpenedAt: typeof body?.reportOpenedAt === "number" ? body.reportOpenedAt : undefined,
    themes: undefined, decoys: undefined, texts: undefined, finalAttempt: undefined,
  };
  captured.body = body;

  if (!body.summary?.trim()) {
    return NextResponse.json({
      score: 0,
      passed: false,
      feedback: "No report was written. Describe the attack you found, the evidence and the action to take.",
      strengths: [],
      gaps: ["The report field was empty: write your analysis before submitting."],
      graded_by: "deterministic",
    } satisfies IncidentReportResponse);
  }

  // English only (reportLanguage.ts): a report in another language is refused, not graded or
  // recorded (the form already holds Submit; this is the server-side backstop).
  if (!isEnglishOnly(body.summary)) {
    return NextResponse.json({ error: ENGLISH_ONLY_MESSAGE }, { status: 422 });
  }

  // The server's answer only: the training's incident on screen (B2), or a B1 shift's named story.
  const truth = await serverTruth(req, body);
  if (truth === "attempts-used") return NextResponse.json(ATTEMPTS_USED);
  if (truth === "ended") return NextResponse.json({ error: "This training has ended. Start a new training to file reports." }, { status: GUEST_ENDED });
  if (truth === "signin") return NextResponse.json({ error: "Your sign-in expired. Sign in again to file this report (your report is kept below)." }, { status: 401 });
  if (truth === "unavailable") return NextResponse.json({ error: "Could not reach your training. Try again in a moment (your report is kept below)." }, { status: 503 });
  if (truth && "neutral" in truth) {
    body = truth.neutral;
    captured.body = body;
  } else if (truth) {
    body = truth.body;
    captured.body = body;
    captured.verified = truth.verified;
  }
  // No training the server can read: graded against nothing (never against a truth the browser sends).

  // score/passed are ALWAYS the deterministic rubric result. The AI path, when it runs,
  // only replaces feedback/strengths/gaps with better-written prose about this same result,
  // and that prose is filtered so it never states the answer (reportFeedback.ts).
  const computed = heuristicGrade(body);
  const result = publicGrade(computed);

  // The paid LLM path is gated behind a signed-in user so anonymous callers
  // can't run up the AI bill. Guests still get a full (heuristic) grade.
  const apiKey = process.env.ANTHROPIC_API_KEY;
  const reportUser = apiKey ? await getAuthedUser() : null;
  if (!apiKey || !reportUser) {
    // R-04 diagnostics: log WHY the deterministic prose ran, never to the learner.
    console.warn(`[incident-report] deterministic feedback: ${!apiKey ? "ANTHROPIC_API_KEY not set" : "no authenticated user"}`);
    return NextResponse.json(result);
  }
  // Spend ceiling (migration 0024). Over budget: the same grade a guest gets.
  if (!(await checkAiBudget(reportUser.orgId)).allowed) {
    console.warn("[incident-report] deterministic feedback: org AI budget reached");
    return NextResponse.json(result);
  }

  try {
    const { default: Anthropic } = await import("@anthropic-ai/sdk");
    // Bounded: a hung provider must fall through to the deterministic prose
    // well inside maxDuration (SDK default is 10 min + 2 retries).
    const client = new Anthropic({ apiKey, timeout: 20_000, maxRetries: 1 });
    const fbTruth = { title: body.attackTitle, mitre: body.attackMitreTechniques ?? [], indicators: body.realIndicators ?? [], decoys: body.decoys ?? [], themes: body.themes ?? [] };
    const msg = await client.messages.create({
      model: process.env.ANTHROPIC_MODEL ?? "claude-haiku-4-5-20251001",
      max_tokens: 640,
      system: [{ type: "text" as const, text: buildSystemPrompt(), cache_control: { type: "ephemeral" as const } }],
      messages: [{ role: "user", content: buildUserPrompt(body.company, body.summary, fbTruth, {
        score: computed.score, passed: computed.passed, subScores: computed.subScores, cited: computed._cited, fabricated: computed._fabricated, gaps: computed.gaps,
      }) }],
    });

    const raw = msg.content.map(c => (c.type === "text" ? c.text : "")).join("").trim();
    const parsed = JSON.parse(raw) as { feedback?: unknown; strengths?: unknown; gaps?: unknown };
    // score/passed are never read from the model. Its prose is shape-checked and stripped of
    // anything of the answer the trainee did not write (GRADE-017, SEC-005).
    const prose = filterModelProse(parsed, body.summary, fbTruth, computed.passed, { feedback: result.feedback, strengths: result.strengths, gaps: result.gaps });
    if (prose.filtered) console.warn("[incident-report] model prose named part of the answer; that part was replaced");

    await recordAiUsage({
      route: "/api/dashboard/incident-report",
      userId: reportUser.id,
      orgId: reportUser.orgId,
      model: msg.model,
      usage: msg.usage,
    });
    return NextResponse.json({ ...result, feedback: prose.feedback, strengths: prose.strengths, gaps: prose.gaps, graded_by: "ai" } satisfies IncidentReportResponse);
  } catch (err) {
    // The real cause (e.g. "credit balance is too low", a retired model) goes to the server log,
    // never to the learner as "temporarily unavailable" (it was chronic, Tal 2026-11-18).
    console.error("[incident-report] AI feedback failed, deterministic prose:", err instanceof Error ? err.message : err);
    return NextResponse.json(result);
  }
}
