/**
 * R3 level rule (Tal 2026-12-11, PLAYTEST-R2 section 4). Measured from the key: at intermediate and
 * above, the indicator that decides a malicious case must sit where only a tool shows it, and the
 * ticket must not hand it over. Pure; the gate and the tests call it with the key (never shipped).
 *
 * Wave P (Tal 2026-12-14): the rule now holds at EVERY level, beginner included. Beginner differs from expert by
 * guidance and the number of tool steps, never by loud cues on the artifact.
 *
 *  L1  every malicious key marks at least one `decides` indicator.
 *  L2  a deciding indicator is required and its `proof` names the tool that proves it.
 *  L3  a deciding indicator needs a tool: its type cannot be read off the artifact (TOOL_PROVEN), or
 *      every one of its spots is a header line or a tool row.
 *  L4  the ticket does not hand it over: no URL, and no domain the key blocks unless the artifact shows
 *      it anyway; at expert, no outcome words (POST, submitted, password field, logged...).
 *  L5  loud artifact cues (a look-alike on screen, a link-text mismatch, a free-mail sender...) are never
 *      required, at any level: they may stay as bonus findings or decoys (weak signals), never as what is needed.
 */
import { clientCase } from "./clientCase";
import { caseSpots } from "./collect";
import type { IndicatorType, PhishCase, PhishKey } from "./types";
import { registrableDomain } from "./urlTools";

export type SpotPlace = "artifact" | "header" | "row";

/** Indicator types that no reading of the artifact can prove: they need a lookup, a log or the source. */
export const TOOL_PROVEN: readonly IndicatorType[] = [
  "new_domain", "bad_reputation", "spf_fail", "dkim_fail", "dmarc_fail", "forged_auth_stamp", "external_origin",
  "return_path_mismatch", "sending_software", "form_offsite", "aitm_proxy", "cloaking", "open_redirect", "cert_issue",
  "malicious_hash", "payload_ran", "account_misused", "credentials_submitted", "fake_browser_ui", "mass_recipients",
];

/** Cues a careful reader sees on the artifact itself. */
export const LOUD_ON_ARTIFACT: readonly IndicatorType[] = [
  "lookalike_domain", "link_text_mismatch", "display_name_spoof", "freemail_sender", "language_errors", "generic_greeting",
  "subdomain_trick", "ip_literal_url", "no_https", "double_extension", "url_shortener", "too_good", "brand_inconsistency",
  "reply_to_mismatch",
];

/** Tool names a `proof` line must use to say where the evidence is. */
export const PROOF_TOOL = /\b(headers?|received|verify signatures|signature check|dns( query)?|domain lookup|whois|rdap|urls? tool|sandbox|proxy|sign-ins?|sign-in log|endpoint|edr|mail search|records?|message trace|ip lookup|attachments? tool|page source|view source|qr decoder|certificate|ct log|arc|audit|vendor master|crm|itsm|mdm|directory)\b/i;

/** "POST" only in capitals (an HTTP method), so a brand name like "Veltra Post" does not match. */
const OUTCOME_WORDS = /\b(submitted|password field|logged an?|flagged|blocked|the proxy|sign-in (from|by)|took over|compromised)\b/i;
const HTTP_POST = /\bPOST(ed)?\b/;

/** Where each spot of the shipped case sits. */
export function spotPlaces(c: PhishCase): Map<string, SpotPlace> {
  const s = clientCase(c);
  const out = new Map<string, SpotPlace>();
  for (const id of caseSpots(s).spots.keys()) out.set(id, "artifact");
  const a = s.artifact;
  if (a.kind === "email") a.headerSpots?.forEach(h => out.set(h.spot, "header"));
  const t = s.tools;
  for (const r of [...(t.proxyLogs ?? []), ...(t.signInLog?.rows ?? []), ...(t.endpointEvents?.rows ?? []), ...(t.mailboxSearch?.rows ?? []), ...(t.businessRecords ?? []), ...(t.auditLogs?.flatMap(l => l.rows) ?? [])])
    if (r.spot) out.set(r.spot, "row");
  // R6: a WHOIS / RDAP block (w-spot) is a tool result, not the artifact.
  for (const d of t.domains) if (d.spot) out.set(d.spot, "row");
  if (t.messageTrace?.spot) out.set(t.messageTrace.spot, "row");
  return out;
}

/** Domains the key's required actions block (block_sender / block_url targets that are not exact URLs or addresses). */
function blockedDomains(k: PhishKey): string[] {
  const out = new Set<string>();
  for (const s of k.actions.required) {
    if (typeof s === "string" || !s.targets) continue;
    if (s.action !== "block_sender" && s.action !== "block_url") continue;
    for (const v of s.targets) {
      if (/^https?:\/\//i.test(v)) { try { out.add(registrableDomain(new URL(v).hostname.toLowerCase())); } catch { /* skip */ } continue; }
      if (v.includes("@") || /^\d+(\.\d+){3}$/.test(v)) continue;
      out.add(registrableDomain(v.toLowerCase()));
    }
  }
  return [...out];
}

/** Everything the learner reads on the artifact (not the tools). */
function artifactText(c: PhishCase): string {
  const a = clientCase(c).artifact;
  if (a.kind === "email") return JSON.stringify({ f: a.fromAddress, n: a.fromName, r: a.replyTo, s: a.subject, b: a.body, at: a.attachments?.map(x => x.name) }).toLowerCase();
  if (a.kind === "web") return JSON.stringify({ u: a.url, b: a.body }).toLowerCase();
  return JSON.stringify({ s: a.sender, m: a.messages }).toLowerCase();
}

export interface LevelProblem { code: "L1" | "L2" | "L3" | "L4" | "L5"; msg: string }

export function levelRuleProblems(c: PhishCase, k: PhishKey): LevelProblem[] {
  if (k.verdict !== "malicious") return [];
  const out: LevelProblem[] = [];
  const places = spotPlaces(c);
  const deciding = k.indicators.filter(i => i.decides);
  if (!deciding.length) out.push({ code: "L1", msg: `${c.level} malicious key marks no indicator as decides` });
  for (const ind of deciding) {
    if (ind.weight !== "required") out.push({ code: "L2", msg: `deciding ${ind.type} is a bonus; it must be required` });
    if (!ind.proof || !PROOF_TOOL.test(ind.proof)) out.push({ code: "L2", msg: `deciding ${ind.type} has no proof naming the tool that shows it` });
    const toolOnlySpots = ind.spots.every(sp => places.get(sp) === "header" || places.get(sp) === "row");
    if (!TOOL_PROVEN.includes(ind.type) && !toolOnlySpots)
      out.push({ code: "L3", msg: `deciding ${ind.type} can be read off the artifact (spots ${ind.spots.filter(sp => places.get(sp) === "artifact").join(", ")}); use a tool-proven type or tool spots only` });
  }
  // L4: the ticket.
  const a = c.artifact;
  const ticket = `${c.brief} ${a.kind === "web" ? a.arrivedFrom : ""}`;
  const art = artifactText(c);
  if (/https?:\/\//i.test(c.brief)) out.push({ code: "L4", msg: "the ticket pastes a URL" });
  for (const d of blockedDomains(k)) {
    const re = new RegExp(`(^|[^a-z0-9-])([a-z0-9-]+\\.)*${d.replace(/[.*+?^${}()|[\]\\-]/g, "\\$&")}(?![a-z0-9-])`, "i");
    if (re.test(ticket) && !re.test(art)) out.push({ code: "L4", msg: `the ticket names ${d}, a domain the key blocks, which the artifact does not show` });
  }
  if (c.level === "expert") { const m = OUTCOME_WORDS.exec(ticket) ?? HTTP_POST.exec(ticket); if (m) out.push({ code: "L4", msg: `the expert ticket narrates the outcome ("${m[0]}")` }); }
  // L5: loud cues among the required indicators.
  const loud = k.indicators.filter(i => i.weight === "required" && LOUD_ON_ARTIFACT.includes(i.type) && i.spots.some(sp => places.get(sp) === "artifact"));
  if (loud.length) out.push({ code: "L5", msg: `${loud.length} loud artifact cue(s) are required (${loud.map(i => i.type).join(", ")}); none may be required at any level. Make them bonus or move the evidence into a tool` });
  return out;
}
