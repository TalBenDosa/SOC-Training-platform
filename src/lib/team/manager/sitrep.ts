/**
 * SITREP feedback (Tal, 2026-12-06). A SITREP the SOC Manager sends to management used to be stored and
 * never read: a made-up "Malware in LAP-23" with no case behind it went through silently. Now every SITREP
 * is checked against what the shift really shows (never the answer key):
 *  - every host it names must be one the team is working (an escalation, a containment, an isolation);
 *    a host that appears only in the raw logs is "not backed by a case", one that appears nowhere is
 *    "not in this shift";
 *  - there must be at least one case on the board;
 *  - actions it reports (isolated, blocked, contained) must be on record;
 *  - it must not call the incident contained before it is, should separate confirmed from not yet known,
 *    and should give the time of the next update.
 * The CISO answers each SITREP in the stakeholder window with a follow-up question aimed at its weakest
 * point, and the report keeps the score. Pure: the director route and the tests share it.
 */
import type { CheckId } from "./questions";
import { NEXT_UPDATE, NOT_OVER, OVERCLAIM, factsOf } from "./questions";
import type { MgrState } from "./state";
import type { Ev } from "@/lib/team/types";
import { asStr } from "@/lib/team/format";
import { readableOr } from "@/lib/team/readable";

export interface SitrepText { situation: string; actions: string; status: string; next: string }
export interface SitrepFacts {
  /** Hosts the team is working: escalated, contained or isolated. */
  caseHosts: string[];
  /** Named hosts that do appear in this shift's logs. */
  feedHosts: string[];
  /** Escalations on the board (open or handled). */
  cases: number;
  /** Containment actions on record (requested and approved, or an isolation). */
  actionsOnRecord: number;
  /** Scope confirmed and nothing pending: only then may a SITREP say "contained". */
  contained: boolean;
}
export type SitrepCheckId = "substance" | "grounded" | "backed" | "actions_real" | "no_overclaim" | "known_unknown" | "next_update";
export interface SitrepCheck { id: SitrepCheckId; label: string; ok: boolean; note?: string }
export interface SitrepFollowUp { text: string; checks: CheckId[]; model: string; objective: string }
export interface SitrepResult { score: number; checks: SitrepCheck[]; hosts: string[]; followUp: SitrepFollowUp }

const LABEL: Record<SitrepCheckId, string> = {
  substance: "Says what is happening in a full sentence",
  grounded: "Every host it names is one the team is working",
  backed: "A case on the board backs it",
  actions_real: "The actions it reports are on record",
  no_overclaim: "Does not call it contained before it is",
  known_unknown: "Separates what is confirmed from what is not yet known",
  next_update: "Gives the time of the next update",
};

/** Host-like names in free text (LAP-23, WS-FIN-2901, SRV-DC01): letters, a dash, and a digit somewhere. */
export function namedHosts(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(/\b[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+\b/g)) {
    const h = m[0].toUpperCase();
    if (!/\d/.test(h) || /^(CVE|SEV|MS|KB|T\d|TA\d|RFC|ISO|NIST|SOC|TIER)-?/.test(h)) continue;
    out.add(h);
  }
  return [...out];
}

const ACTION_CLAIM = /\b(isolat\w*|contain\w*|quarantin\w*|block\w*|disabl\w*|reset\w*|revok\w*|cut off|took .* offline|wiped|reimag\w*)\b/i;
const NEGATED_ACTION = /\b(not (yet )?|no |before |will |going to |plan to |want to |need to |requesting |requested |asked to )(be )?(isolat|contain|quarantin|block|disabl|reset|revok)/i;
const HONEST = /\b(confirmed|not (yet )?(known|confirmed|clear|verified)|unknown|unclear|suspect\w*|possibl\w*|likely|under investigation|investigating|still (checking|looking|investigating)|no evidence (so far|yet)|we (do not|don'?t) know)\b/i;

export function checkSitrep(t: SitrepText, f: SitrepFacts): SitrepResult {
  const all = `${t.situation} ${t.actions} ${t.status} ${t.next}`;
  const hosts = namedHosts(all);
  const caseSet = new Set(f.caseHosts.map(h => h.toUpperCase()));
  const feedSet = new Set(f.feedHosts.map(h => h.toUpperCase()));
  const notInShift = hosts.filter(h => !caseSet.has(h) && !feedSet.has(h));
  const noCase = hosts.filter(h => !caseSet.has(h) && feedSet.has(h));
  const claimsAction = ACTION_CLAIM.test(t.actions) && !NEGATED_ACTION.test(t.actions);
  const overclaims = !f.contained && OVERCLAIM.test(`${t.status} ${t.situation}`) && !NOT_OVER.test(`${t.status} ${t.situation}`);

  const checks: SitrepCheck[] = [
    { id: "substance", label: LABEL.substance, ok: t.situation.trim().split(/\s+/).filter(Boolean).length >= 6, note: "One short line does not tell management what is going on." },
    {
      id: "grounded", label: LABEL.grounded, ok: notInShift.length === 0 && noCase.length === 0,
      note: notInShift.length ? `${notInShift.join(", ")}: not in this shift's logs or cases.` : noCase.length ? `${noCase.join(", ")}: in the logs, but nobody on the team has a case on it.` : undefined,
    },
    { id: "backed", label: LABEL.backed, ok: f.cases > 0, note: "There is no case on the board yet: management hears about an incident the team has not raised." },
    { id: "actions_real", label: LABEL.actions_real, ok: !claimsAction || f.actionsOnRecord > 0, note: "It reports an isolation or a block that is not on record." },
    { id: "no_overclaim", label: LABEL.no_overclaim, ok: !overclaims, note: "It says contained or resolved while the scope is not confirmed." },
    { id: "known_unknown", label: LABEL.known_unknown, ok: HONEST.test(all), note: "Say what is confirmed and what is still being checked." },
    { id: "next_update", label: LABEL.next_update, ok: NEXT_UPDATE.test(all), note: "Give a time for the next update." },
  ].map(c => (c.ok ? { id: c.id as SitrepCheckId, label: c.label, ok: true } : (c as SitrepCheck)));

  const passed = checks.filter(c => c.ok).length;
  let score = Math.round((10 * passed) / checks.length);
  // Facts the shift does not support outweigh good form: a SITREP built on them stays low.
  if (!checks[1].ok || !checks[2].ok || !checks[3].ok) score = Math.min(score, 3);

  return { score, checks, hosts, followUp: followUpFor(checks, t, notInShift, noCase) };
}

const CISO = "Maya Klein (CISO)";
function followUpFor(checks: SitrepCheck[], t: SitrepText, notInShift: string[], noCase: string[]): SitrepFollowUp {
  const failed = new Set(checks.filter(c => !c.ok).map(c => c.id));
  const topic = readableOr(t.situation.trim().slice(0, 80), "");
  const got = `Got your SITREP${topic ? ` ("${topic}")` : ""}.`;
  if (notInShift.length || (failed.has("backed") && !noCase.length)) {
    const what = notInShift.length ? `I can't find ${notInShift.join(", ")} anywhere in today's alerts or on the team's board` : "I don't see any case on the team's board behind it";
    return {
      text: `${CISO}: "${got} ${what}. Where did this come from, and what has the team actually confirmed?"`,
      checks: ["substance", "status", "no_overclaim", "next_update"],
      objective: "Correct the record: management must only hear what the team has confirmed",
      model: "Say plainly that the earlier report was not confirmed, what the team has actually seen so far (the cases on the board, or 'nothing confirmed yet'), and when you will update her.",
    };
  }
  if (noCase.length || failed.has("backed")) return {
    text: `${CISO}: "${got} Who on the team is working ${noCase.join(", ") || "this"}? I don't see a case for it. What evidence do we have?"`,
    checks: ["substance", "reason", "no_overclaim", "next_update"],
    objective: "Back the report with the team's work: who owns it and what the evidence is",
    model: "Name who is working it (or that you are asking Tier-1 to open a case now), the evidence so far, what is not confirmed yet, and the time of the next update.",
  };
  if (failed.has("actions_real")) return {
    text: `${CISO}: "${got} You wrote that action was taken, but I don't see an isolation or a block on record. Has it actually been done?"`,
    checks: ["substance", "status", "no_overclaim"],
    objective: "Report actions only once they are done",
    model: "Correct it: what was requested, what is approved, what is done, and who is doing the rest.",
  };
  if (failed.has("no_overclaim")) return {
    text: `${CISO}: "${got} You say it's contained. Is the scope confirmed, or could there be more hosts?"`,
    checks: ["substance", "status", "no_overclaim", "next_update"],
    objective: "Never contained before the scope is confirmed",
    model: "Say it is not confirmed contained yet, what the team is still checking, and when the next update comes.",
  };
  if (failed.has("known_unknown")) return {
    text: `${CISO}: "${got} What part of this is confirmed, and what is still a guess?"`,
    checks: ["substance", "honest_data", "next_update"],
    objective: "Separate confirmed facts from open questions",
    model: "Two lists in plain words: confirmed (with the evidence) and not yet known (with what the team is checking), plus the time of the next update.",
  };
  if (failed.has("next_update") || failed.has("substance")) return {
    text: `${CISO}: "${got} When do I get the next update, and what will it cover?"`,
    checks: ["substance", "next_update"],
    objective: "A fixed time for the next update",
    model: "A time ('in 15 minutes', 'by 10:30') and what the update will answer.",
  };
  return {
    text: `${CISO}: "${got} Clear, thank you. Do you need anything from me right now: people, a decision, a call to the business?"`,
    checks: ["substance", "need_decision", "reason"],
    objective: "Know what you need from management",
    model: "A clear yes or no with the reason (load on the team, a decision only she can make, a business owner to call).",
  };
}

// ── Live wiring (director route) ─────────────────────────────────────────────

/** Seconds after a SITREP before the CISO answers it (she reads it first). */
export const SITREP_REPLY_AFTER_MS = 45_000;
export const sitrepQid = (seq: number) => `q_sitrep_${seq}`;

/** The newest SITREP the CISO has not answered yet and has had time to read, if any. */
export function pendingSitrep(events: Ev[], s: Pick<MgrState, "questions" | "nowMs">): { seq: number; text: SitrepText } | null {
  const last = [...events].reverse().find(e => e.type === "sitrep.sent");
  if (!last || s.questions.some(q => q.qid === sitrepQid(last.seq))) return null;
  const at = last.occurred_at ? Date.parse(last.occurred_at) : NaN;
  if (!Number.isFinite(at) || s.nowMs - at < SITREP_REPLY_AFTER_MS) return null;
  const p = (last.payload ?? {}) as Record<string, unknown>;
  return { seq: last.seq, text: { situation: asStr(p.situation), actions: asStr(p.actions), status: asStr(p.status), next: asStr(p.next) } };
}

/** What the shift shows when the CISO reads the SITREP; `feedHosts` are the named hosts found in the logs. */
export function sitrepFacts(s: MgrState, feedHosts: string[]): SitrepFacts {
  const caseHosts = [...s.escalations.map(e => e.host), ...s.containments.map(c => c.target), ...s.isolatedHosts.map(h => h.host)].filter(Boolean);
  return {
    caseHosts, feedHosts, cases: s.escalations.length,
    actionsOnRecord: s.containments.filter(c => c.status === "approved" || c.status === "executed").length + s.isolatedHosts.length,
    contained: factsOf(s).contained,
  };
}
