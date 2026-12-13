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
 *  G30   Exchange Online's Network-Message-Id (and the equal Filtering-Correlation-Id) carries the .NET tick
 *        count of the moment EOP accepted the message in its last group (08df... in late 2026); the value must
 *        match the EOP Received hop within a minute, so ids sort in time order.
 *  G31   message trace counts what message trace records: recipients and delivery, Safe Links clicks. It
 *        has no reply counter (a reply is shown in the mail search instead).
 *  G32   a PHPMailer message keeps PHPMailer's own header order (createHeader: Date, To, From, Cc, Reply-To,
 *        Subject, Message-ID, X-Mailer, MIME-Version, Content-Type) and its boundary "b1=_" + the same unique id
 *        as the Message-ID local part (setBoundaries, PHPMailer 6).
 *  G33   every sender domain the learner meets (From and Reply-To of the artifact, senders in the mail search)
 *        has a Domain lookup entry, the organisation's own domain excepted.
 *  G25c  briefs do not clear spots in advance: no ticket line that vouches for an earlier message
 *        ("she says the card payment was her train ticket", "the code was hers").
 */
import type { PhishCase, PhishKey } from "../src/lib/phishing/types";
import { addresses, scopeCandidates, targetCandidates } from "../src/lib/phishing/collect";
import { registrableDomain } from "../src/lib/phishing/urlTools";
import { clientCase } from "../src/lib/phishing/clientCase";
import { normTarget, sameAccount } from "../src/lib/phishing/grade";
import { parseMailDate } from "../src/lib/phishing/timezone";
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

function unfold(raw: string): string[] {
  const out: string[] = [];
  for (const l of raw.replace(/\r\n/g, "\n").split("\n")) {
    if (l === "") break;
    if (/^[ \t]/.test(l) && out.length) out[out.length - 1] += " " + l.trim(); else out.push(l);
  }
  return out;
}

export function checkR5Headers(c: PhishCase, report: Report): void {
  const shipped = clientCase(c);
  const blocks: { name: string; raw: string }[] = [];
  if (shipped.artifact.kind === "email") blocks.push({ name: "artifact", raw: shipped.artifact.rawHeaders });
  for (const m of shipped.tools.mailboxSearch?.messages ?? []) blocks.push({ name: m.id, raw: m.rawHeaders });
  for (const b of blocks) {
    const lines = unfold(b.raw);
    const ids = lines.map(l => /^X-MS-(?:Exchange-Organization-Network-Message-Id|Office365-Filtering-Correlation-Id):\s*[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-([0-9a-f]{12})/i.exec(l)?.[1]).filter((x): x is string => !!x);
    if (!ids.length) continue;
    const rec = lines.filter(l => /^Received:/i.test(l));
    const eop = rec.find(l => /by \S+\.mail\.protection\.outlook\.com/i.test(l));
    const utc = eop ? parseMailDate(eop.slice(eop.lastIndexOf(";") + 1)) : null;
    if (utc === null) continue;
    for (const g of ids) {
      const ms = Number((BigInt("0x" + g + "0000") - 621355968000000000n) / 10000n);
      if (Math.abs(ms - utc) > 60000) report("G30", c.id, `${b.name}: Network-Message-Id time group ${g} is ${new Date(ms).toISOString()}, but EOP accepted the message at ${new Date(utc).toISOString()}`);
    }
  }
  for (const b of blocks) {
    const lines = unfold(b.raw);
    if (!lines.some(l => /^X-Mailer:\s*PHPMailer/i.test(l))) continue;
    const ORDER = ["date", "to", "from", "cc", "reply-to", "subject", "message-id", "x-mailer", "mime-version", "content-type"];
    const seq = lines.map(l => /^([A-Za-z-]+):/.exec(l)?.[1].toLowerCase() ?? "").filter(n => ORDER.includes(n));
    const pos = seq.map(n => ORDER.indexOf(n));
    if (pos.some((p, i) => i > 0 && p < pos[i - 1])) report("G32", c.id, `${b.name}: PHPMailer writes ${ORDER.join(", ")} in that order; found ${seq.join(", ")}`);
    const mid = lines.map(l => /^Message-ID:\s*<([^@>]+)@/i.exec(l)?.[1]).find(Boolean);
    const bnd = lines.map(l => /boundary="([^"]+)"/i.exec(l)?.[1]).find(Boolean);
    if (mid && bnd && bnd !== `b1=_${mid}`) report("G32", c.id, `${b.name}: PHPMailer's boundary is "b1=_" + the Message-ID's unique id (b1=_${mid}); found ${bnd}`);
  }
  const have = new Set(c.tools.domains.map(d => registrableDomain(d.domain)));
  const want = new Set<string>();
  if (c.artifact.kind === "email") for (const x of [...addresses(c.artifact.fromAddress), ...addresses(c.artifact.replyTo ?? "")]) want.add(registrableDomain(x.split("@")[1]));
  for (const r of c.tools.mailboxSearch?.rows ?? []) for (const x of addresses(r.sender)) want.add(registrableDomain(x.split("@")[1]));
  for (const d of want) if (d !== registrableDomain(c.org.domain) && !have.has(d)) report("G33", c.id, `sender domain ${d} has no Domain lookup entry`);
  if (c.tools.messageTrace && "replied" in c.tools.messageTrace) report("G31", c.id, "message trace has no reply counter; show a reply in the mail search");
}
