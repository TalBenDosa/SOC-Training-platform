/**
 * Writes a blind play pack for phishing playtests: one JSON per case with exactly what the
 * learner's browser holds (clientCase(): the visible case file as the page ships it, no key; the
 * gateway stamp merged into the headers at every level, R3), plus a `ui` block with what the page derives from it (the URLs tool
 * rows, the labels and actions offered for the channel, the scope and target choices), and a
 * README with the answer form.
 * Usage: npx tsx scripts/phish-playpack.ts <outDir>
 */
import { smsTimeLabel } from "../src/lib/phishing/smsTime";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { PHISH_CASES } from "../src/lib/phishing/cases";
import { clientCase } from "../src/lib/phishing/clientCase";
import { scopeOptionsAt, targetCandidates, urlSources, urlToolEntries } from "../src/lib/phishing/collect";
import { orderedPhishCases } from "../src/lib/phishing/order";
import { addressBarText } from "../src/lib/phishing/urlTools";
import { ACTION_WHEN, actionOffered, actionTargets, CLEAR_REASONS, INDICATOR_TYPES, RESPONSE_ACTIONS, type ResponseAction } from "../src/lib/phishing/types";
import { authFieldHelp, AUTH_FIELDS, GRADING_RULES, MAX_LABELS_PER_SPOT, SCOPE_KINDS } from "../src/lib/phishing/grade";
import { caseZone, fmtInZone, fmtLocal, headerTimes, showTime, zoneLabel } from "../src/lib/phishing/timezone";
import { ARC_LINE, AUTH_MEANING, BEGINNER_ARC_NOTE, BEGINNER_HEADERS_LINES, stripArcHeaders, caseGlossary, groupedActions, NO_LINK_HINT, guidanceAt, plainHelp, PROXY_HELP, VERDICT_DEFS } from "../src/lib/phishing/guidance";

const out = process.argv[2];
if (!out) throw new Error("out dir required");
mkdirSync(join(out, "cases"), { recursive: true });
const list = orderedPhishCases(PHISH_CASES);
for (const raw of list) {
  const c = clientCase(raw);
  const deep = c.level === "advanced" || c.level === "expert";
  const scope = scopeOptionsAt(c);
  const targets = targetCandidates(c);
  const grouped = groupedActions(c.level, c.channel);
  const actions = grouped
    ? grouped.flatMap(g => g.actions)
    : (Object.keys(RESPONSE_ACTIONS) as ResponseAction[]).filter(a => actionOffered(a, c.channel));
  const guide = guidanceAt(c.level);
  const t = c.tools;

  // The URLs tool lists a URL that is not on the artifact or in the ticket only once the learner opened where it sits.
  const closed = new Set(urlToolEntries(c, () => false, { tabs: new Set(), ran: new Set() }).map(u => u.url));
  const zone = caseZone(c.org);
  const local = (time: string, tz?: string) => { const v = showTime(time, tz, zone); return `${v.shown}${v.summer ? ` ${v.summer}` : ""}${v.logged ? ` (logged ${v.logged})` : ""}`; };
  const ui = {
    clock: `${c.org.name} local time, ${zoneLabel(zone)}. Every log time is shown in it. Raw message headers keep each server's own zone; headerTimesLocal lists them in local time (Date first, then the hops oldest first). Certificate and intel dates are UTC.`,
    // R5: the address bar shows the host as a browser displays it (Unicode for an internationalised name); artifact.url is the ASCII form the URL tool and the logs hold.
    ...(c.artifact.kind === "web" ? { addressBar: addressBarText(c.artifact.url) } : {}),
    ...(c.artifact.kind === "email" ? { headerTimesLocal: (() => { const all = headerTimes(c.artifact.rawHeaders); return [...all.filter(h => h.header === "Date"), ...all.filter(h => h.header !== "Date").reverse()]; })().map(h => ({ header: h.header === "Date" ? "Date" : `Received by ${h.host ?? "?"}`, local: fmtLocal(h.utc, zone), asWritten: h.logged, ...(h.header === "Date" && c.artifact.kind === "email" && c.artifact.senderLocation ? { atSenderLocation: `${fmtInZone(h.utc, c.artifact.senderLocation.tz)} (${c.artifact.senderLocation.place}, the sender's stated location)` } : {}) })) } : {}),
    rowTimesLocal: {
      ...(t.proxyLogs?.length ? { proxy: t.proxyLogs.map(r => local(r.time, t.proxyTz)) } : {}),
      ...(t.signInLog?.rows.length ? { signin: t.signInLog.rows.map(r => local(r.time, t.signInLog!.tz)) } : {}),
      ...(t.endpointEvents?.rows.length ? { endpoint: t.endpointEvents.rows.map(r => local(r.time, t.endpointEvents!.tz)) } : {}),
      ...(t.mailboxSearch?.rows.length ? { mailbox: t.mailboxSearch.rows.map(r => local(r.time, t.mailboxSearch!.tz)) } : {}),
      ...(t.auditLogs?.length ? { audit: t.auditLogs.map(l => ({ source: l.source, times: l.rows.map(r => local(r.time, l.tz)) })) } : {}),
    },
    guidance: guide,
    // R7 playtest: the page shows the glossary at every level (deep neutral definitions at advanced and expert), so the pack does too.
    glossary: caseGlossary(c).map(g => ({ term: g.term, tabs: g.tabs, def: g.def })),
    ...(c.artifact.kind === "email" && guide !== "none" ? { worksheetHelp: Object.fromEntries(AUTH_FIELDS.map(f => [f.key, authFieldHelp(f, guide, c.org.mailPlatform)])) } : {}),
    ...(c.artifact.kind === "email" && plainHelp(guide) ? { worksheetMeaning: AUTH_MEANING, noLinkHint: NO_LINK_HINT } : {}),
    ...(t.proxyLogs?.length && plainHelp(guide) ? { proxyHelp: PROXY_HELP } : {}),
    ...(grouped ? { actionGroups: grouped } : {}),
    // The URLs tool rows. QR payloads appear once decoded; a URL found only in a tool appears once that tool is opened.
    urlsTool: urlToolEntries(c).map(u => ({ url: u.url, where: u.where, ...(closed.has(u.url) ? {} : { listedOnlyAfterOpening: urlSources(c, u.url).filter(x => x !== "ticket") }) })),
    labelsOffered: Object.keys(INDICATOR_TYPES).filter(t => (INDICATOR_TYPES[t as keyof typeof INDICATOR_TYPES].channels as readonly string[]).includes(c.channel)),
    actionsOffered: actions.map(a => ({ action: a, label: RESPONSE_ACTIONS[a].label, does: RESPONSE_ACTIONS[a].does, ...(ACTION_WHEN[a] ? { when: ACTION_WHEN[a] } : {}), ...(deep && actionTargets(a).length ? { targetKinds: actionTargets(a) } : {}) })),
    ...(c.artifact.kind === "email" ? { gatewayStamp: "shown in rawHeaders", verifySignatures: "artifact.verify holds what the Verify signatures button prints" } : {}),
    ...(c.level !== "beginner" && Object.values(scope).some(v => v.length) ? { scopeChoices: scope } : {}),
    ...(c.level === "expert" ? { askFirstStep: true } : {}),
    ...(deep ? { targetChoices: targets } : {}),
  };
  // R6: a web artifact lists the address bar (what the learner sees) before the ASCII url and the saved source,
  // so the pack never shows the punycode form first.
  // Wave R (R11 playtest): the page source is a tool step (View source, "Fetch the page source"), so the pack keeps it
  // under tools.viewSource, and a form block shows no post target (the page never draws it; the source and the sandbox do).
  const strip = (bs: import("../src/lib/phishing/types").Block[]): unknown[] => bs.map(b => b.t === "form" ? (({ action: _a, ...r }) => r)(b) : b.t === "popup" ? { ...b, body: strip(b.body) } : b);
  const artifact = c.artifact.kind === "web"
    ? (() => { const { kind, url, source: _s, body, ...rest } = c.artifact; return { kind, addressBar: addressBarText(url), url, ...rest, body: strip(body) }; })()
    : c.artifact.kind === "sms"
      ? { ...c.artifact, messages: c.artifact.messages.map(m => ({ ...m, time: smsTimeLabel(m.time) })) }
      // Wave R: at beginner the Headers tool hides the ARC set and its verifier lines, and says so.
      : c.level === "beginner" && stripArcHeaders(c.artifact.rawHeaders).hidden > 0
        ? { ...c.artifact, rawHeaders: stripArcHeaders(c.artifact.rawHeaders).text, verify: (c.artifact.verify ?? []).filter(v => v.header === "DKIM-Signature"), arcHiddenNote: BEGINNER_ARC_NOTE }
        : c.artifact;
  const tools = c.artifact.kind === "web" ? { viewSource: { how: "View source tab, after pressing 'Fetch the page source'. Files the page loads are listed in the URLs tool once the source is fetched.", source: c.artifact.source }, ...c.tools } : c.tools;
  writeFileSync(join(out, "cases", `${c.id}.json`), JSON.stringify({ ...c, artifact, tools, ui }, null, 2));
}

const md: string[] = [];
md.push("# Phishing Investigation - blind play pack", "");
md.push("Each file in cases/ is exactly what the learner's page holds for one case (the ticket, the artifact and every tool result), plus a `ui` block with what the page derives from it. There is NO answer in it.", "");
md.push("## How the page works", "");
md.push("- The learner reads the ticket, then the artifact. Everything with a `spot` id is clickable on the page (header values, sender, links, buttons, logos, phone numbers, attachments, form fields, page elements, and rows in the log tools). Clicking a spot offers two things:");
md.push(`  - **Indicator**: up to ${MAX_LABELS_PER_SPOT} labels per spot, from the labels offered for the channel (\`ui.labelsOffered\`). One label claims one indicator. A spot that is not an indicator costs points.`);
md.push("  - **Checked: benign**: the learner checked the spot and it shows the message is NOT an attack, with one reason (below). A right legitimate or spam verdict needs at least one right \"Checked: benign\" mark, otherwise it counts as a guess.");
md.push("- Web cases: the page source is not part of the artifact. It is a tool step (`tools.viewSource`): the learner opens View source and presses Fetch the page source; files the page loads then appear in the URLs tool. A form on the page never shows where it posts; the source and the sandbox run do.");
md.push("- Tools: Headers (raw message source), URLs (`ui.urlsTool`, with sandbox detonation), Domain lookup (WHOIS/RDAP, certificate, reputation), DNS query (TXT/MX/A), IP lookup, Attachments, QR decoder, Message trace, Proxy logs, Mail search, Sign-ins, Endpoint, Records (when the case has them).");
md.push("- Our gateway's verification stamp (Authentication-Results and Received-SPF, plus an ARC set where our own mail system adds one: Gmail on inbound mail, Exchange Online only in some flows, for example a message that arrives with an ARC chain from a list; the Verify signatures output marks our own set) is in the headers at every level, as in a real mailbox. A passing stamp says the sending domain is who it claims to be, not that the message is safe. The Headers tool also has a Verify signatures button: its output is `artifact.verify` (and `verify` on each earlier message in Mail search). It sits next to our MX's Received line: above it on Exchange Online and Postfix, below it on Google. Exchange Online writes no authserv-id (its Authentication-Results starts with spf=) and its Received-SPF names receiver=protection.outlook.com; a gateway that writes one (Postfix with OpenDMARC, Google) starts the line with its own host name. A result line anywhere else, or with another authserv-id, was written by someone else and proves nothing (RFC 8601).");
md.push(`- At beginner the Headers tool opens with: "${BEGINNER_HEADERS_LINES.join(" ")}"`);
md.push(`- Where an ARC-Authentication-Results line and an Authentication-Results line both appear, the Headers tool says (every level but expert): "${ARC_LINE}"`);
md.push("- Web cases: the page's address bar shows `ui.addressBar`, the address the way a browser displays it (an internationalised host in Unicode). `artifact.url` is the same address in the ASCII form that the URL tool, the proxy and DNS hold.");
md.push("- Email cases have an authentication worksheet (below).");
md.push("- Guidance fades by level (`ui.guidance`): every level gets the \"Terms in this case\" glossary (`ui.glossary`, each term shown in the tools named in `tabs`; plain definitions at beginner and intermediate, neutral field definitions at advanced and expert); beginner and intermediate also get plain-language worksheet help with what each DMARC result means for the verdict (`ui.worksheetMeaning`) and the hint that no link does not mean safe (`ui.noLinkHint`) and a one-line proxy reading guide (`ui.proxyHelp`); advanced short help; expert none. Beginners get a short action list in groups, intermediates a longer grouped list (`ui.actionGroups`); advanced and expert get every action.");
md.push("- Score out of 100, weighted by level (R4): beginner verdict 30, indicators 30, worksheet 20, actions 20; intermediate verdict 25, indicators 30, worksheet 20, actions 25, plus a light scope step of 10 (accounts only) when the case's rows name accounts; advanced verdict 15, indicators 30, worksheet 15, scope 20, actions 20; expert verdict 10, indicators 30, worksheet 15, scope 20, actions 25. SMS and web cases have no worksheet; its share is spread over the other parts in proportion. A right verdict that nothing proves counts as a guess and earns half the verdict points.");
md.push("- Follow-up findings (advanced and expert): what the attacker did after the click (a reused session, a mailbox rule, a payee or card used, a token refreshed, a payload run, a second victim). The learner marks those tool rows with an Aftermath label; they count in the scope part.");
md.push("- \"Checked: benign\" in a malicious case (for example the genuine earlier texts of a thread) earns a small bonus, at most 2 points. The scope step is skipped when the verdict is spam or legitimate.");
md.push("", "Verdict definitions (shown next to the buttons):", ...(["malicious", "spam", "legitimate"] as const).map(v => `- **${VERDICT_DEFS[v].label}**: ${VERDICT_DEFS[v].def}`), "");
md.push("- Then the learner picks a verdict (malicious / spam / legitimate) and response actions (`ui.actionsOffered`). At advanced and expert the learner also fills a **scope** step (`ui.scopeChoices`) and aims each action that takes a target (`targetKinds`, choices in `ui.targetChoices`). At intermediate a light scope step asks only for the accounts affected, when `ui.scopeChoices` is present. At expert (`ui.askFirstStep`), after choosing a malicious verdict, the learner names which chosen action comes first (`first`).", "");
md.push("## How marks and actions are scored (shown in the Decide panel)", "", ...GRADING_RULES.map(r => `- ${r}`), "", "Scope rules (advanced and expert; accounts only at intermediate):", ...SCOPE_KINDS.map(k => `- **${k.label}**: ${k.help}`), "");
md.push("## Cases in page order", "", "| # | id | level | channel | title |", "|---|---|---|---|---|");
list.forEach((c, i) => md.push(`| ${i + 1} | ${c.id} | ${c.level} | ${c.artifact.kind} | ${c.title} |`));
md.push("", "## Indicator labels (the label menu; each case lists the ones offered for its channel)", "");
for (const [k, v] of Object.entries(INDICATOR_TYPES)) md.push(`- \`${k}\` (${v.family}; ${v.channels.join(", ")}): ${v.label}. ${v.help} Example: ${v.example}`);
md.push("", "## \"Checked: benign\" reasons", "");
for (const [k, v] of Object.entries(CLEAR_REASONS)) md.push(`- \`${k}\`: ${v.label}. ${v.help}`);
md.push("", "## Response actions (each case lists the ones offered for its channel)", "");
for (const [k, v] of Object.entries(RESPONSE_ACTIONS)) md.push(`- \`${k}\` (${v.channels.join(", ")}${"targets" in v ? `; target: ${(v.targets as readonly string[]).join(" or ")}` : ""}): ${v.label}`);
md.push("", "## Scope step (advanced and expert)", "");
for (const k of SCOPE_KINDS) md.push(`- \`${k.key}\`: ${k.label}. ${k.help}`);
md.push("", "## Authentication worksheet (email cases)", "");
for (const f of AUTH_FIELDS) md.push(`- \`${f.key}\` (${f.kind}): ${f.label}. ${f.help}`);
md.push("", "dmarcPolicy is one of `none` / `quarantine` / `reject` / `no record`. dmarcResult is one of `pass` / `fail` / `none` (none = no DMARC record, so DMARC is not applied). Booleans are true/false.");
md.push("", "## Submission format (one JSON file per case)", "");
md.push(`Indicator marks (the \`flags\` field): one entry per label; the same spot may appear up to ${MAX_LABELS_PER_SPOT} times with different labels. Actions: a plain id, or at advanced and expert \`{ "action": ..., "targets": [...] }\` with targets copied from \`ui.targetChoices\`. Scope values are copied from \`ui.scopeChoices\`; leave a group empty when nothing in it is affected.`, "");
md.push("```json", JSON.stringify({
  case: "<id>",
  verdict: "malicious|spam|legitimate",
  flags: [{ spot: "<spot id>", type: "<label>", evidence: "<which tool result proves it>" }, { spot: "<same spot id>", type: "<second label>", evidence: "..." }],
  clears: [{ spot: "<spot id>", reason: "<clear reason>", evidence: "<which tool result proves it is fine>" }],
  actions: ["<action>", { action: "<action with a target>", targets: ["<value from ui.targetChoices>"] }],
  scope: { recipients: ["<value>"], accounts: [], hosts: [] },
  first: "<expert only: the chosen action you take first>",
  auth: { sendingIp: "", envelopeDomain: "", fromDomain: "", dkimDomain: "", spfAuthorizes: true, dkimValid: true, spfAligned: true, dkimAligned: true, dmarcPolicy: "reject|quarantine|none|no record", dmarcResult: "pass|fail|none" },
  preToolVerdict: { verdict: "malicious|spam|legitimate", confidence: "low|medium|high", note: "decided after the ticket and the artifact, before opening any tool" },
  confidence: "low|medium|high",
}, null, 2), "```");
writeFileSync(join(out, "README.md"), md.join("\n"));
console.log(`pack: ${list.length} cases -> ${out}`);
