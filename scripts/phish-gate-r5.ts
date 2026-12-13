/**
 * Gate checks from the round-5 playtest (Tal 2026-12-13). Called by validate-phishing.ts for every case.
 * Each check guards a defect class the testers found, so it cannot come back.
 *
 *  G25b  records and statuses are raw: no business-record line worded like an indicator label or a
 *        response action ("Marketing consent: None found", "registration lock: Not set", "payment is never
 *        requested by text", "never through a link in an email"), and no mail-search status that carries the
 *        filter's verdict ("Quarantined (spoof)"). Quoted help-page text is checked too: a quote is still on screen.
 *  G29   every choice list asks for a decision (advanced and expert): a scope group that has right values
 *        also offers at least one plausible wrong one, and an action aimed at targets of one kind is offered at
 *        least one candidate of that kind that is not a right target. Accounts are real identifiers: no
 *        "<id>@<org domain>" made from a cloud user id, a code-hosting handle or a service account.
 *  G25c  briefs do not clear spots in advance: no ticket line that vouches for an earlier message
 *        ("she says the card payment was her train ticket", "the code was hers").
 */
import type { PhishCase, PhishKey } from "../src/lib/phishing/types";
import { scopeCandidates, targetCandidates } from "../src/lib/phishing/collect";
import { clientCase } from "../src/lib/phishing/clientCase";
import { normTarget, sameAccount } from "../src/lib/phishing/grade";
import { actionTargets, specAction } from "../src/lib/phishing/types";

type Report = (code: string, id: string, msg: string) => void;

const RECORD_LABEL_WORDS = /\b(none found|not set\b|no consent\b|consent (?:recorded|given|found)\b|never (?:through|via|by|in) (?:a |an )?(?:link|text|sms|email|e-mail)|(?:is|are) never (?:requested|asked|sent|charged)\b)/i;
const STATUS_VERDICT = /\((?:spoof|phish\w*|malware|bulk|spam|high confidence phish)\)/i;
const BRIEF_CLEARS = /\b(?:she|he|they) says? (?:that )?(?:the|this|both|all) [^.]{0,80}\b(?:was|were) (?:hers|his|theirs|genuine|real|fine|legitimate)\b|\b(?:code|payment|message|text|mail) was (?:hers|his)\b/i;

export function checkR5(c: PhishCase, _k: PhishKey, report: Report): void {
  const t = c.tools;
  for (const r of t.businessRecords ?? []) for (const f of r.fields) {
    const m = RECORD_LABEL_WORDS.exec(`${f.k}: ${f.v}`);
    if (m) report("G25b", c.id, `record ${r.spot ?? r.title} line "${f.k}" is worded like a label or an action ("${m[0]}"): show the raw record`);
  }
  // Sandbox notes quote help pages; a quoted policy line that answers the case is still on screen.
  for (const u of t.urls) for (const txt of [u.screenshotNote, ...(u.httpRequests ?? []).map(r => r.note)]) {
    const m = txt ? RECORD_LABEL_WORDS.exec(txt) : null;
    if (m) report("G25b", c.id, `sandbox note of ${u.url} is worded like a label or an action ("${m[0]}")`);
  }
  for (const r of t.mailboxSearch?.rows ?? []) {
    const m = STATUS_VERDICT.exec(r.status);
    if (m) report("G25b", c.id, `mail search status "${r.status}" carries a filter verdict ("${m[0]}")`);
  }
  const m = BRIEF_CLEARS.exec(c.brief);
  if (m) report("G25c", c.id, `the brief vouches for a spot in advance ("${m[0]}")`);
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}@/i;

export function checkR5Choices(c: PhishCase, k: PhishKey, report: Report): void {
  if (c.level !== "advanced" && c.level !== "expert") return;
  const shipped = clientCase(c);
  const sc = scopeCandidates(shipped);
  for (const a of sc.accounts) if (UUID.test(a)) report("G29", c.id, `account choice ${a} is an id with the organisation's domain added, not an account`);
  if (k.scope && k.verdict === "malicious") for (const kind of ["recipients", "accounts", "hosts"] as const) {
    const right = [...k.scope[kind], ...(k.scope.optional?.[kind] ?? [])];
    if (!k.scope[kind].length) continue;
    const same = (x: string, v: string) => (kind === "accounts" ? sameAccount(x, v) : normTarget(x) === normTarget(v));
    const wrong = sc[kind].filter(x => !right.some(v => same(x, v)));
    if (!wrong.length) report("G29", c.id, `scope ${kind}: every choice offered (${sc[kind].join(", ")}) is a right answer; add a plausible wrong one`);
  }
  const tc = targetCandidates(shipped);
  for (const s of k.actions.required) {
    if (typeof s === "string" || !s.targets?.length) continue;
    const kinds = actionTargets(specAction(s));
    const offered = kinds.flatMap(kd => tc[kd]);
    const wrong = offered.filter(x => !s.targets!.some(v => normTarget(v) === normTarget(x) || sameAccount(v, x)));
    if (!wrong.length) report("G29", c.id, `${s.action}: every target offered (${offered.join(", ")}) is a right target`);
  }
}
