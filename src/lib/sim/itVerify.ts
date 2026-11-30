import type { TelemetryEvent } from "@/lib/sim/types";
import { storyStepVerdict } from "@/lib/sim/storyTruth";

/**
 * "Verify with IT": the analyst phones the IT Help Desk and asks whether the action in a
 * log was authorised (a change ticket, an approved request, a sanctioned tool). One rule
 * for the single-user dashboard and the team exercise, so the answer always matches the
 * event's ground truth:
 *   1. an answer authored on the event (it_verify_* / it_context) wins;
 *   2. an FP decoy: IT confirms the approval its explanation rests on (the same ticket the
 *      team feed shows as a ServiceNow record);
 *   3. part of an attack: IT has no ticket / the tool is not allowed (on the solo dashboard a
 *      solo story row takes its step's verdict, never "no ATT&CK tag = routine", TOOL-003);
 *   4. routine activity: IT finds the ticket, built from the row's own time, actor and host.
 * On the solo dashboard the desk answers like a real one (TOOL-004, see ItVerifyOptions), and
 * every answer, authored or built, agrees with the row it answers (PRO-003, anchorToRow).
 * The team feed carries no answer key, so there the answer is computed on the server
 * (POST /api/team/sessions/[id]/it-verify) from the fired log with its answers joined back.
 */

export type ItVerifyResult = "confirmed" | "unverified";
export interface ItVerifyAnswer { result: ItVerifyResult; message: string }

/** Privileged / account changes: the "is there a change ticket?" question. */
export const IT_ADMIN_EVENT_TYPES = new Set([
  "group_modify", "account_modify", "account_create", "account_delete",
  "privilege_escalation", "privileged_operation", "role_assignment",
  "cloud_role_change", "linux_priv_change",
]);

/** Remote-access / remote-admin tools: the "is this tool allowed here?" question. */
const REMOTE_TOOL = /\b(anydesk|teamviewer|screenconnect|connectwisecontrol|splashtop|rustdesk|atera|quickassist|psexec(?:svc)?)\b/i;
const REMOTE_TOOL_TYPES = new Set(["process_create", "file_create", "service_install", "edr_alert"]);
const TOOL_LABEL: Record<string, string> = {
  anydesk: "AnyDesk", teamviewer: "TeamViewer", screenconnect: "ScreenConnect", connectwisecontrol: "ScreenConnect",
  splashtop: "Splashtop", rustdesk: "RustDesk", atera: "Atera", quickassist: "Quick Assist", psexec: "PsExec", psexecsvc: "PsExec",
};

export function remoteToolOf(ev: TelemetryEvent): string | null {
  if (ev.source !== "edr" && ev.source !== "sysmon") return null;
  if (!REMOTE_TOOL_TYPES.has(ev.event_type)) return null;
  const hay = [ev.process?.name, ev.process?.cmdline, ev.file?.name, ev.description].filter(Boolean).join(" ");
  const m = hay.match(REMOTE_TOOL);
  return m ? (TOOL_LABEL[m[1].toLowerCase()] ?? m[1]) : null;
}

/** Whether the log offers the "Verify with IT" call. */
export function itVerifyApplies(ev: TelemetryEvent): boolean {
  return !!ev.it_verify_result || !!ev.it_context || IT_ADMIN_EVENT_TYPES.has(ev.event_type) || remoteToolOf(ev) !== null;
}

/**
 * The approval reference an FP decoy's explanation cites ("ticket HR-2026-117",
 * "Reference GL-AUDIT-2026-03", "(QB-HR-2026-S14)") — an ID with a digit, right
 * after a ticket/reference word or in parentheses, never a hostname.
 */
export function approvalRefOf(text: string | undefined): string | null {
  if (!text) return null;
  const re = /(?:ticket|ref(?:erence)?|approval ref|access request|request|covers)\s*:?\s*([A-Za-z]{2,}[A-Za-z0-9]*(?:-[A-Za-z0-9]+)*)|\(([A-Za-z]{2,}[A-Za-z0-9]*(?:-[A-Za-z0-9]+)*)\)/gi;
  for (const m of text.matchAll(re)) {
    const id = m[1] ?? m[2] ?? "";
    if (id === id.toUpperCase() && /\d/.test(id) && !/^(WS|LT|LAP|WKS|SRV|DC|NB)-/.test(id)) return id;
  }
  return null;
}

type Verdict = "tp" | "escalate" | "fp" | "benign" | "informational";

/**
 * A step of the solo dashboard's attack story (useLiveEvents ids its rows `atk_…`, a SIEM
 * mirror `atk_…__siem`; a story row may also carry its incident id). Noise rows never do.
 */
export function isSoloStoryRow(ev: Pick<TelemetryEvent, "id" | "incident_id">): boolean {
  return /^atk_/.test(String(ev.id ?? "")) || !!ev.incident_id;
}

/**
 * Ground truth for the IT answer: the caller's verdict when it has one (the team answer key);
 * on a solo story row the step's own verdict (storyStepVerdict: every step is part of the attack
 * unless it is a baseline, a decoy or an informational record). TOOL-003: a story step with no
 * ATT&CK tag (a 4724 reset done with stolen credentials) used to fall through to "no tag =
 * routine work" and IT approved the attacker's change.
 */
function verdictOf(ev: TelemetryEvent, verdict?: string): Verdict {
  if (ev.expected_verdict === "fp" || ev.fp_explanation) return "fp";
  const v = (verdict ?? ev.expected_verdict) as Verdict | undefined;
  if (v) return v;
  if (isSoloStoryRow(ev)) return storyStepVerdict(ev);
  if (ev.is_baseline) return "benign";
  // A noise row (or a team log without a key): only an ATT&CK-mapped detection is read as an attack.
  return ev.mitre_technique ? "tp" : "benign";
}

const localPart = (s?: string) => (s ?? "").split("@")[0];
const SYSTEM_ACCOUNT = /^(system|local service|network service)$/i;
function whoOf(ev: TelemetryEvent): string {
  const who = localPart(ev.user_email ?? ev.user?.email) || ev.process?.user?.split("\\").pop() || "";
  return SYSTEM_ACCOUNT.test(who) ? "" : who;
}
const HOST_SOURCES = new Set(["edr", "sysmon", "ad", "windows_security", "linux_audit", "virtualization"]);
/** A machine name, never a bare tenant domain ("nexacorp.com"). */
const hostOf = (ev: TelemetryEvent) =>
  ev.hostname && HOST_SOURCES.has(ev.source) && !/^[a-z0-9-]+\.[a-z]{2,}$/i.test(ev.hostname) ? ev.hostname : "";

/** What the caller is asking IT about, in a few words. */
function subjectOf(ev: TelemetryEvent): { what: string; kind: "forward" | "mfa" | "password" | "consent" | "vault" | "change" } {
  const d = (ev.description ?? "").toLowerCase();
  const t = `${d} ${JSON.stringify(ev.raw ?? {})}`.toLowerCase();
  if (/inbox rule|forward|mailbox rule|new-inboxrule|set-mailbox/.test(t)) return { what: "this mail-forwarding rule", kind: "forward" };
  if (/consent|oauth|service principal|app registration/.test(t) && ev.event_type !== "privileged_operation") return { what: "this app consent or registration", kind: "consent" };
  if (/checked out|check-?out|vault|psm session/.test(t)) return { what: "this privileged-account checkout", kind: "vault" };
  // sign-in methods and passwords only on account changes, read from the description (a raw
  // "mfaAuthenticated" flag on a cloud API call is not an MFA change)
  if (ev.event_type === "account_modify" && /authenticator|security info|authentication method|mfa|two-factor|verify push|factor was/.test(d)) return { what: "this change to the account's sign-in methods", kind: "mfa" };
  if (ev.event_type === "account_modify" && /password/.test(d)) return { what: "this password change", kind: "password" };
  switch (ev.event_type) {
    case "account_create": return { what: "creating this account", kind: "change" };
    case "account_delete": return { what: "deleting this account", kind: "change" };
    case "group_modify": return { what: "this group-membership change", kind: "change" };
    case "role_assignment": case "cloud_role_change": return { what: "this role or permission change", kind: "change" };
    case "privilege_escalation": return { what: "granting these privileges", kind: "change" };
    case "linux_priv_change": return { what: "this root / sudo activity", kind: "change" };
    case "privileged_operation": return { what: "this privileged operation", kind: "change" };
    default: return { what: "this change", kind: "change" };
  }
}

function forWhom(ev: TelemetryEvent): string {
  const who = whoOf(ev), host = hostOf(ev);
  return `${who ? ` involving ${who}` : ""}${host ? ` on ${host}` : ""}`;
}

/** Who made the change: the record's subject account (Windows SubjectUserName) when it names one, else the row's user. */
function actorOf(ev: TelemetryEvent): string {
  const raw = (ev.raw ?? {}) as Record<string, unknown>;
  const subj = String(raw["winlog.event_data.SubjectUserName"] ?? raw["SubjectUserName"] ?? "").trim().split("\\").pop() ?? "";
  if (subj && subj !== "-" && !/\$$/.test(subj) && !SYSTEM_ACCOUNT.test(subj)) return subj;
  return whoOf(ev);
}
/** The account a change was made TO (a reset password), when the record names one other than the actor. */
function targetOf(ev: TelemetryEvent, actor: string): string {
  const raw = (ev.raw ?? {}) as Record<string, unknown>;
  const t = String(raw["winlog.event_data.TargetUserName"] ?? raw["TargetUserName"] ?? "").trim().split("\\").pop() ?? "";
  return t && t !== "-" && !/\$$/.test(t) && !/\s/.test(t) && t.toLowerCase() !== actor.toLowerCase() ? t : "";
}
const isServiceAccount = (who: string) => /^(svc|sa|ci)[-_.]/i.test(who) || /\$$|service|pipeline|automation|deploy/i.test(who);

// ─── The row's own clock (PRO-003) ──────────────────────────────────────────────

const DAY_MIN = 1440;
const pad2 = (n: number) => String(n).padStart(2, "0");
const fmtMin = (m: number) => { const x = ((Math.round(m) % DAY_MIN) + DAY_MIN) % DAY_MIN; return `${pad2(Math.floor(x / 60))}:${pad2(x % 60)}`; };
/** Minutes past midnight UTC of the row, or null. */
function rowMinute(ev: TelemetryEvent): number | null {
  const ms = Date.parse(ev.ts ?? "");
  if (!Number.isFinite(ms)) return null;
  const d = new Date(ms);
  return d.getUTCHours() * 60 + d.getUTCMinutes();
}
/** Forward distance on the 24 h clock from a to b, 0..1439. */
const ahead = (a: number, b: number) => (((b - a) % DAY_MIN) + DAY_MIN) % DAY_MIN;

/** Stable [0,1) per log and salt: the same row always gets the same answer from IT. */
function roll(ev: TelemetryEvent, salt: string): number {
  const key = `${ev.id ?? ""}|${ev.event_type ?? ""}|${ev.ts ?? ""}|${salt}`;
  let h = 2166136261 >>> 0;
  for (let i = 0; i < key.length; i++) { h ^= key.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0; }
  h ^= h >>> 15; h = Math.imul(h, 0x2c1b3c6d) >>> 0; h ^= h >>> 12;
  return (h >>> 0) / 4294967296;
}

const WINDOW = /(?<![\d:.])([01]?\d|2[0-3]):([0-5]\d)(?![\d:])(\s*(?:UTC|Z)\b)?(\s*(?:to|until|and|-|–)\s*)([01]?\d|2[0-3]):([0-5]\d)(?![\d:])(\s*(?:UTC|Z)\b)?/gi;
const CLOCK = /(?<![\d:.])([01]?\d|2[0-3]):([0-5]\d)(?![\d:])(\s*(?:UTC|Z)\b)?/g;
const END_WORD = /\b(until|till|revoked|removed|removal|expires?|expiry|ends?|closes?|closing|by|before|scheduled)\b[^.:\d]{0,12}$/i;
const PERFORMER = /\b(performed|carried out|actioned|executed|done|completed)\s+by\s+/gi;

/** The row's date, YYYY-MM-DD (UTC), or null. */
function rowDay(ev: TelemetryEvent): string | null {
  const ms = Date.parse(ev.ts ?? "");
  return Number.isFinite(ms) ? new Date(ms).toISOString().slice(0, 10) : null;
}

/**
 * An authored IT answer, re-anchored to the row it answers (PRO-003). Authored text was
 * written against the authored event's time; on the feed the row is rebased to the shift,
 * so "today's 13:30 to 18:00 window" answered a 22:05 row and "(2026-05-10 only)" answered
 * a November one. Every calendar date becomes the row's date, a time window that does not
 * contain the row moves to one that does (same length, at least 90 min), a single clock time
 * keeps its meaning (raised up to three hours before the row, revoked after it), and
 * "performed by <someone>" names the account the record shows doing it. Text that already
 * agrees with the row is left alone.
 */
export function anchorToRow(text: string, ev: TelemetryEvent): string {
  const row = rowMinute(ev);
  const day = rowDay(ev);
  if (row === null || day === null || !text) return text;
  let out = text.replace(/\b20\d\d-[01]\d-[0-3]\d\b/g, day);

  const kept: string[] = [];
  const hold = (s: string) => { kept.push(s); return `\u0000${kept.length - 1}\u0000`; };
  out = out.replace(WINDOW, (m: string, h1: string, m1: string, _z1: string, sep: string, h2: string, m2: string) => {
    const s = Number(h1) * 60 + Number(m1), e = Number(h2) * 60 + Number(m2);
    const dur = ahead(s, e) || 60;
    if (ahead(s, row) <= dur) return hold(m);
    const start = Math.floor(row / 30) * 30 - 30 * (1 + Math.floor(roll(ev, "win") * 2));
    return hold(`${fmtMin(start)}${sep}${fmtMin(start + Math.max(dur, 90))} UTC`);
  });
  out = out.replace(CLOCK, (m: string, hh: string, mm: string, _z: string, offset: number, whole: string) => {
    const t = Number(hh) * 60 + Number(mm);
    const before = whole.slice(Math.max(0, offset - 28), offset);
    if (END_WORD.test(before)) {
      // an end (revoked / removed / until): after the row, within the working day
      if (ahead(row, t) > 0 && ahead(row, t) <= 720) return m;
      return hold(`${fmtMin(Math.ceil((row + 120 + 60 * Math.floor(roll(ev, "end") * 3)) / 30) * 30)} UTC`);
    }
    // a start (raised / opened / approved at): at most three hours before the row
    if (ahead(t, row) <= 180) return m;
    return hold(`${fmtMin(row - 5 - Math.floor(roll(ev, "start") * 25))} UTC`);
  });
  out = out.replace(/\u0000(\d+)\u0000/g, (_m: string, i: string) => kept[Number(i)]);

  const actor = actorOf(ev);
  if (actor) {
    out = out.replace(PERFORMER, (m: string, _verb: string, offset: number, whole: string) =>
      whole.slice(offset + m.length).toLowerCase().startsWith(actor.toLowerCase()) ? m : `${m}\u0001`);
    // "\u0001<someone>" up to the end of the clause → the actor the record names
    out = out.replace(/\u0001(?:[^.;,()]|\b[A-Z]\.(?=\s|$))*/g, actor);
  }
  return out;
}

// ─── The Service Desk's answer ──────────────────────────────────────────────────

/** A ServiceNow-style number for the ticket the desk found (CHG0031842 / RITM0012345 / INC0045678). */
function ticketOf(ev: TelemetryEvent, kind: string): string {
  const prefix = kind === "password" || kind === "mfa" ? "INC"
    : ev.event_type === "account_create" || ev.event_type === "group_modify" || ev.event_type === "account_delete" ? "RITM" : "CHG";
  return `${prefix}${String(10000 + Math.floor(roll(ev, "ticket") * 89999)).padStart(7, "0")}`;
}

/** A change window around the row: starts 30-60 min before it, runs 2-4 h. */
function windowOf(ev: TelemetryEvent): string {
  const row = rowMinute(ev) ?? 12 * 60;
  const start = Math.floor(row / 30) * 30 - 30 * (1 + Math.floor(roll(ev, "win") * 2));
  const len = 120 + 60 * Math.floor(roll(ev, "len") * 3);
  return `${fmtMin(start)} to ${fmtMin(start + len)} UTC`;
}

/** The ticket the desk found for routine admin work, built from the row's own time, actor and host. */
function ticketMessage(ev: TelemetryEvent, what: string, kind: string): string {
  const actor = actorOf(ev);
  const id = ticketOf(ev, kind);
  const row = rowMinute(ev);
  const raised = row === null ? "" : ` at ${fmtMin(row - 5 - Math.floor(roll(ev, "raised") * 25))} UTC`;
  const target = targetOf(ev, actor);
  if ((kind === "password" || kind === "mfa") && target && actor) {
    return `IT found ${id}: ${target} called the Service Desk today${raised}, locked out, and ${actor} handled it on that ticket.`;
  }
  const approver = id.startsWith("RITM") ? "the requester's line manager" : "the change manager";
  return `IT found ${id} for ${what}${forWhom(ev)}: raised today${raised}${actor ? ` by ${actor}` : ""}, approved by ${approver}, window ${windowOf(ev)}.`;
}

const noTicketYet = (ev: TelemetryEvent, what: string, actor: string) =>
  `IT has no ticket yet for ${what}${forWhom(ev)}. They reached ${actor}, who says it was an urgent fix and the ticket will be raised afterwards. IT cannot confirm it until the ticket exists.`;
const unreachable = (ev: TelemetryEvent, what: string, actor: string) =>
  `IT found no ticket for ${what}${forWhom(ev)}. They left a message for ${actor || "the account owner"} and have had no answer yet.`;

export interface ItVerifyOptions {
  /**
   * The desk answers like a real one (TOOL-004): most routine admin work has a ticket, some is a
   * standard change, some has no ticket yet or an owner IT cannot reach; an attack step has no
   * ticket (unless authored), and sometimes only an owner who does not answer or an "urgent fix,
   * ticket to follow" claim. Default: on when the log alone is passed (the solo dashboard), off
   * when the caller passes the answer key's verdict (the team route), where the result stays the
   * plain ground truth.
   */
  realistic?: boolean;
}

/** The IT answer for one log, or null when the call doesn't apply. */
export function itVerifyAnswer(ev: TelemetryEvent, ...args: [verdict?: string, opts?: ItVerifyOptions]): ItVerifyAnswer | null {
  const [verdict, opts] = args;
  const realistic = opts?.realistic ?? args.length === 0;
  if (ev.it_verify_result && ev.it_verify_message) return { result: ev.it_verify_result, message: anchorToRow(ev.it_verify_message, ev) };
  if (ev.it_context) return { result: ev.it_context.result, message: anchorToRow(ev.it_context.message, ev) };
  if (!itVerifyApplies(ev)) return null;
  const v = verdictOf(ev, verdict);
  const attack = v === "tp" || v === "escalate";
  const tool = remoteToolOf(ev);

  if (ev.it_verify_result) {
    // authored result without a message: say it plainly for this event
    return ev.it_verify_result === "confirmed"
      ? { result: "confirmed", message: `IT confirms ${subjectOf(ev).what}${forWhom(ev)} was requested and approved.` }
      : { result: "unverified", message: `IT has no ticket, change or approval for ${subjectOf(ev).what}${forWhom(ev)}, and nobody in IT recognises it.` };
  }

  if (tool) {
    const host = hostOf(ev);
    if (attack) {
      return { result: "unverified", message: `${tool} is not on the approved software list, and IT has no request to install or run it${host ? ` on ${host}` : ""}. The Service Desk uses only its own managed remote-support tool and never asks staff to install one themselves.` };
    }
    if (v === "fp" && ev.fp_explanation) return { result: "confirmed", message: approvalMessage(ev) };
    return { result: "confirmed", message: `IT confirms the ${tool} activity${host ? ` on ${host}` : ""} is their own administrative work.` };
  }

  if (v === "fp" && ev.fp_explanation) return { result: "confirmed", message: approvalMessage(ev) };

  const { what, kind } = subjectOf(ev);
  const actor = actorOf(ev);
  const u = roll(ev, "desk");
  if (attack) {
    // No ticket covers an attacker's change. A real desk sometimes cannot reach the account's
    // owner, and an insider or a hijacked admin can claim "urgent fix, ticket to follow": the same
    // words routine work gets, so the call alone never settles a row.
    if (realistic && actor && u >= 0.6) {
      if (u >= 0.85 && !isServiceAccount(actor)) return { result: "unverified", message: noTicketYet(ev, what, actor) };
      return { result: "unverified", message: unreachable(ev, what, actor) };
    }
    if (kind === "forward") return { result: "unverified", message: `No change request or HR approval covers ${what}${forWhom(ev)}. IT did not set it up.` };
    if (kind === "consent") return { result: "unverified", message: `IT has no request to approve or register this app, and it is not on the list of approved applications.` };
    if (kind === "vault") return { result: "unverified", message: `There is no approved change or maintenance window covering ${what}${forWhom(ev)}, and no ticket is attached to it.` };
    return { result: "unverified", message: `IT searched the change and request queues: there is no ticket, change or approval for ${what}${forWhom(ev)}, and nobody in IT recognises it.` };
  }
  if (kind === "password" && /changed (?:their|her|his) own|changed password|self-service/i.test(ev.description ?? "")) {
    return { result: "confirmed", message: `A self-service password change${forWhom(ev)}: the user reset it through the password portal. Nothing for IT to follow up.` };
  }
  if (realistic && u >= 0.62) {
    if (u < 0.77) return { result: "confirmed", message: `IT says ${what}${forWhom(ev)} is a standard pre-approved change, so no individual ticket is raised for it, and nothing about it has been reported to the desk today.` };
    if (u < 0.9 && actor && !isServiceAccount(actor)) return { result: "unverified", message: noTicketYet(ev, what, actor) };
    return { result: "unverified", message: unreachable(ev, what, actor) };
  }
  return { result: "confirmed", message: ticketMessage(ev, what, kind) };
}

/** FP decoy: IT confirms the approval the explanation rests on, citing its reference. */
function approvalMessage(ev: TelemetryEvent): string {
  const exp = ev.fp_explanation ?? "";
  const ref = approvalRefOf(exp);
  // The sentence that states the approval (an explanation may open with analyst reasoning:
  // "An auto-forward of ALL mail ... fires a HIGH alert. Triage resolves it to benign: ... ticket INC-90123").
  const sentences = exp.split(/(?<=\.)\s|\s—\s/).map(x => x.trim().replace(/\.$/, "")).filter(Boolean);
  const APPROVAL = /approv|ticket|request|authori[sz]|signed off|change (?:record|window)/i;
  const stated = sentences.find(x => APPROVAL.test(x) && (!ref || x.includes(ref))) ?? sentences.find(x => APPROVAL.test(x));
  const first = (stated ?? sentences[0] ?? "").replace(/^[^:]*\b(benign|triage|resolves?|false positive)\b[^:]*:\s*/i, "");
  const base = first.length > 8 ? first : "the activity was requested and approved";
  return anchorToRow(`IT confirms: ${base}${ref && !base.includes(ref) ? ` (${ref})` : ""}.`, ev);
}
